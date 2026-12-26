import React, { createContext, useContext, useEffect, useState } from 'react';
import { api } from '../services/api';
import { authService, UserProfile } from '../services/auth';

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<UserProfile>;
  ownerQuickLogin: (role: UserProfile['role'], ownerKey: string) => Promise<UserProfile>;
  register: (email: string, fullName: string, password: string, role?: string) => Promise<UserProfile>;
  setSession: (token: string, user: UserProfile) => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('aisoc_token');
    if (!token) {
      setLoading(false);
      return;
    }
    authService
      .me()
      .then((u) => setUser(u))
      .catch(() => localStorage.removeItem('aisoc_token'))
      .finally(() => setLoading(false));
  }, []);

  const login = async (email: string, password: string) => {
    const res = await authService.login(email, password);
    localStorage.setItem('aisoc_token', res.access_token);
    setUser(res.user);
    return res.user;
  };

  const ownerQuickLogin = async (role: UserProfile['role'], ownerKey: string) => {
    const res = await authService.ownerQuickLogin(role, ownerKey);
    localStorage.setItem('aisoc_token', res.access_token);
    setUser(res.user);
    return res.user;
  };

  const register = async (email: string, fullName: string, password: string, role = 'INDIVIDUAL_USER') => {
    const res = await authService.register(email, fullName, password, role);
    localStorage.setItem('aisoc_token', res.access_token);
    setUser(res.user);
    return res.user;
  };

  const setSession = (token: string, nextUser: UserProfile) => {
    localStorage.setItem('aisoc_token', token);
    setUser(nextUser);
  };

  const logout = () => {
    api.post('/api/auth/logout', {}).catch(() => {});
    localStorage.removeItem('aisoc_token');
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, ownerQuickLogin, register, setSession, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
