'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Checkbox } from '@/components/ui/checkbox';
import { Plus, Users, Loader2, KeyRound } from 'lucide-react';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { useAuth } from '@/store/auth';
import { useRouter } from 'next/navigation';
import { useI18n } from '@/i18n';

interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  organization_id: number | null;
  created_at: string;
  must_change_password?: boolean;
}

export default function UsersPage() {
  const { t } = useI18n();
  const [users, setUsers] = useState<User[]>([]);
  const [organizations, setOrganizations] = useState<{ id: number; name: string }[]>([]);
  const [loading, setLoading] = useState(true);
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [resettingId, setResettingId] = useState<number | null>(null);
  const [formData, setFormData] = useState({
    email: '',
    username: '',
    password: '',
    full_name: '',
    role: 'analyst',
    organization_id: '' as string,
    must_change_password: true,
  });
  const { toast } = useToast();
  const { user: currentUser } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (currentUser && currentUser.role !== 'admin') {
      router.push('/dashboard');
      return;
    }
    fetchUsers();
    fetchOrganizations();
  }, [currentUser, router]);

  const fetchOrganizations = async () => {
    try {
      const data = await api.getOrganizations();
      setOrganizations(Array.isArray(data) ? data : []);
    } catch {
      setOrganizations([]);
    }
  };

  const fetchUsers = async () => {
    try {
      const data = await api.getUsers();
      setUsers(data);
    } catch (error) {
      toast({
        title: t('common.error'),
        description: t('users.failedToFetchUsers'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  const handleCreate = async () => {
    if (!formData.email || !formData.username || !formData.password || !formData.full_name) {
      toast({
        title: t('common.error'),
        description: t('schedules.pleaseFillInAllRequired'),
        variant: 'destructive',
      });
      return;
    }

    setSubmitting(true);
    try {
      const payload: Parameters<typeof api.createUser>[0] = {
        email: formData.email,
        username: formData.username,
        password: formData.password,
        full_name: formData.full_name,
        role: formData.role,
        must_change_password: formData.must_change_password,
      };
      if (formData.organization_id) {
        payload.organization_id = parseInt(formData.organization_id, 10);
      } else {
        payload.organization_id = null;
      }
      await api.createUser(payload);
      toast({
        title: t('common.success'),
        description: formData.must_change_password
          ? t('users.userCreatedTheyWillBe')
          : t('users.userCreatedSuccessfully'),
      });
      setCreateDialogOpen(false);
      setFormData({ email: '', username: '', password: '', full_name: '', role: 'analyst', organization_id: '', must_change_password: true });
      fetchUsers();
    } catch (error: any) {
      toast({
        title: t('common.error'),
        description: error.response?.data?.detail || t('users.failedToCreateUser'),
        variant: 'destructive',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleForceReset = async (user: User) => {
    setResettingId(user.id);
    try {
      await api.forcePasswordReset(user.id);
      toast({
        title: t('users.passwordResetRequired'),
        description: t('users.mustSetANewPassword', { value: user.full_name || user.email }),
      });
      fetchUsers();
    } catch (error: any) {
      toast({
        title: t('common.error'),
        description: error.response?.data?.detail || t('users.failedToForcePasswordReset'),
        variant: 'destructive',
      });
    } finally {
      setResettingId(null);
    }
  };

  const getRoleColor = (role: string) => {
    switch (role) {
      case 'admin':
        return 'bg-red-500/20 text-red-400';
      case 'analyst':
        return 'bg-blue-500/20 text-blue-400';
      case 'viewer':
        return 'bg-green-500/20 text-green-400';
      default:
        return 'bg-gray-500/20 text-gray-400';
    }
  };

  return (
    <MainLayout>
      <Header title={t('nav.users')} subtitle={t('users.manageUserAccountsAndPermissions')} />

      <div className="p-6">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-2">
            <Users className="h-5 w-5 text-muted-foreground" />
            <span className="text-muted-foreground">
              {t('users.user', { usersCount: users.length })}
            </span>
          </div>

          <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                {t('common.addUser')}
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>{t('common.createUser')}</DialogTitle>
                <DialogDescription>{t('users.addANewUserTo')}</DialogDescription>
              </DialogHeader>

              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <Label htmlFor="full_name">{t('common.fullName')}</Label>
                  <Input
                    id="full_name"
                    placeholder={t('common.johnDoe')}
                    value={formData.full_name}
                    onChange={(e) => setFormData({ ...formData, full_name: e.target.value })}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="username">{t('login.username')}</Label>
                  <Input
                    id="username"
                    placeholder="johndoe"
                    value={formData.username}
                    onChange={(e) => setFormData({ ...formData, username: e.target.value })}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="email">{t('common.email')}</Label>
                  <Input
                    id="email"
                    type="email"
                    placeholder="john@example.com"
                    value={formData.email}
                    onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="password">{t('common.initialPassword')}</Label>
                  <Input
                    id="password"
                    type="password"
                    placeholder="••••••••"
                    value={formData.password}
                    onChange={(e) => setFormData({ ...formData, password: e.target.value })}
                  />
                </div>

                <div className="flex items-start gap-2">
                  <Checkbox
                    id="must_change_password"
                    checked={formData.must_change_password}
                    onCheckedChange={(checked) =>
                      setFormData({ ...formData, must_change_password: checked === true })
                    }
                  />
                  <div className="grid gap-1 leading-none">
                    <Label htmlFor="must_change_password" className="cursor-pointer">
                      {t('users.requirePasswordChangeAtFirst')}
                    </Label>
                    <p className="text-xs text-muted-foreground">
                      {t('users.thePasswordAboveIsTemporary')}
                    </p>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label>{t('common.role')}</Label>
                  <Select
                    value={formData.role}
                    onValueChange={(value) => setFormData({ ...formData, role: value })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="admin">{t('nav.group.admin')}</SelectItem>
                      <SelectItem value="analyst">{t('common.analyst')}</SelectItem>
                      <SelectItem value="viewer">{t('common.viewer')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>{t('dashboard.breakdown.group.organization')}</Label>
                  <Select
                    value={formData.organization_id || 'none'}
                    onValueChange={(value) => setFormData({ ...formData, organization_id: value === 'none' ? '' : value })}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder={t('users.noOrganizationNoDataAccess')} />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">{t('common.noOrganization')}</SelectItem>
                      {organizations.map((org) => (
                        <SelectItem key={org.id} value={String(org.id)}>
                          {org.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">
                    {t('users.userWillOnlySeeAssets')}
                  </p>
                </div>
              </div>

              <DialogFooter>
                <Button variant="outline" onClick={() => setCreateDialogOpen(false)}>
                  {t('common.cancel')}
                </Button>
                <Button onClick={handleCreate} disabled={submitting}>
                  {submitting ? (
                    <>
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      Creating...
                    </>
                  ) : (
                    t('common.createUser')
                  )}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>

        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('common.name')}</TableHead>
                <TableHead>{t('common.email')}</TableHead>
                <TableHead>{t('common.role')}</TableHead>
                <TableHead>{t('dashboard.breakdown.group.organization')}</TableHead>
                <TableHead>{t('common.status')}</TableHead>
                <TableHead>{t('common.created')}</TableHead>
                <TableHead className="text-right">{t('common.actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center py-8">
                    <Loader2 className="h-6 w-6 animate-spin mx-auto" />
                  </TableCell>
                </TableRow>
              ) : users.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center py-8 text-muted-foreground">
                    {t('users.noUsersFound')}
                  </TableCell>
                </TableRow>
              ) : (
                users.map((user) => (
                  <TableRow key={user.id}>
                    <TableCell className="font-medium">{user.full_name}</TableCell>
                    <TableCell>{user.email}</TableCell>
                    <TableCell>
                      <Badge className={getRoleColor(user.role)}>{user.role}</Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {user.organization_id
                        ? organizations.find((o) => o.id === user.organization_id)?.name ?? t('scansIdDetail.org', { organization_id: user.organization_id })
                        : '—'}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <Badge variant={user.is_active ? 'default' : 'secondary'}>
                          {user.is_active ? t('common.active') : t('common.inactive')}
                        </Badge>
                        {user.must_change_password && (
                          <Badge className="bg-amber-500/20 text-amber-400">{t('common.resetPending')}</Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {formatDate(user.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => handleForceReset(user)}
                        disabled={resettingId === user.id || user.must_change_password}
                        title={user.must_change_password ? t('users.userAlreadyHasAPending') : t('users.forceThisUserToSet')}
                      >
                        {resettingId === user.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <KeyRound className="h-3.5 w-3.5 mr-1.5" />
                        )}
                        {t('common.forceReset')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </Card>
      </div>
    </MainLayout>
  );
}














