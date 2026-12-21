"""Notification and tenant-isolated real-time WebSocket broadcast service."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from fastapi import WebSocket
from sqlalchemy.orm import Session

from backend.auth.rbac import Role
from backend.database.models import Notification
from backend.database.repositories.notification_repo import NotificationRepository


@dataclass
class ConnectedClient:
    websocket: WebSocket
    user_id: int
    organization_id: int | None
    role: str


class ConnectionManager:
    """Manage authenticated WebSocket clients with strict tenant isolation."""

    def __init__(self) -> None:
        self.active_connections: list[ConnectedClient] = []

    async def connect(
        self,
        websocket: WebSocket,
        user_id: int = 0,
        organization_id: int | None = None,
        role: str = Role.INDIVIDUAL_USER.value,
    ) -> None:
        await websocket.accept()
        self.active_connections.append(
            ConnectedClient(websocket=websocket, user_id=user_id, organization_id=organization_id, role=role)
        )

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections = [c for c in self.active_connections if c.websocket is not websocket]

    def _can_receive(self, client: ConnectedClient, target_user_id: int | None, target_org_id: int | None) -> bool:
        if client.role == Role.SUPER_ADMIN.value:
            return True
        if target_user_id is not None and client.user_id == target_user_id:
            return True
        if target_org_id is not None and client.organization_id == target_org_id and client.role in {
            Role.ORGANIZATION_ADMIN.value,
            Role.SECURITY_ANALYST.value,
        }:
            return True
        return False

    async def broadcast(
        self,
        message: dict[str, Any],
        user_id: int | None = None,
        organization_id: int | None = None,
    ) -> None:
        dead: list[WebSocket] = []
        for client in list(self.active_connections):
            if not self._can_receive(client, user_id, organization_id):
                continue
            try:
                await client.websocket.send_json(message)
            except Exception:
                dead.append(client.websocket)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


def create_notification(
    db: Session,
    title: str,
    message: str,
    severity: str = "INFO",
    user_id: int | None = None,
    organization_id: int | None = None,
) -> Notification:
    repo = NotificationRepository(db)
    notif = repo.create(
        title=title,
        message=message,
        severity=severity,
        user_id=user_id,
        organization_id=organization_id,
    )
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(
            ws_manager.broadcast(
                {
                    "type": "notification",
                    "id": notif.id,
                    "title": notif.title,
                    "message": notif.message,
                    "severity": notif.severity,
                },
                user_id=user_id,
                organization_id=organization_id,
            )
        )
    except RuntimeError:
        pass
    return notif
