'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { OrganizationSetupWizard } from '@/components/organizations/OrganizationSetupWizard';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Plus, Building2, Globe, Trash2, Edit, MoreHorizontal, Loader2 } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import Link from 'next/link';
import { useI18n } from '@/i18n';

interface Organization {
  id: number;
  name: string;
  description?: string;
  domain?: string;
  domains?: string[];
  created_at: string;
  asset_count?: number;
  vulnerability_count?: number;
  critical_count?: number;
  high_count?: number;
  medium_count?: number;
  low_count?: number;
}

export default function OrganizationsPage() {
  const { t } = useI18n();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [loading, setLoading] = useState(true);
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const { toast } = useToast();

  const fetchOrganizations = async () => {
    try {
      const data = await api.getOrganizations();
      setOrganizations(data);
    } catch (error) {
      toast({
        title: t('common.error'),
        description: t('organizations.failedToFetchOrganizations'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOrganizations();
  }, []);

  const handleDelete = async (id: number) => {
    if (!confirm(t('organizations.areYouSureYouWant'))) return;

    try {
      await api.deleteOrganization(id);
      toast({
        title: t('common.success'),
        description: t('organizations.organizationDeletedSuccessfully'),
      });
      fetchOrganizations();
    } catch (error: any) {
      toast({
        title: t('common.error'),
        description: error.response?.data?.detail || t('organizations.failedToDeleteOrganization'),
        variant: 'destructive',
      });
    }
  };

  return (
    <MainLayout>
      <Header title={t('nav.organizations')} subtitle={t('organizations.manageYourOrganizationsAndTheir')} />

      <div className="p-6">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-2">
            <Building2 className="h-5 w-5 text-muted-foreground" />
            <span className="text-muted-foreground">
              {t('organizations.organization', { organizationsCount: organizations.length })}
            </span>
          </div>

          <Button onClick={() => setCreateDialogOpen(true)}>
            <Plus className="h-4 w-4 mr-2" />
            {t('common.addOrganization')}
          </Button>
          <OrganizationSetupWizard
            open={createDialogOpen}
            onOpenChange={setCreateDialogOpen}
            onCreated={() => fetchOrganizations()}
          />
        </div>

        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('common.name')}</TableHead>
                <TableHead>{t('common.domain')}</TableHead>
                <TableHead>{t('nav.assets')}</TableHead>
                <TableHead>{t('common.vulnerabilities')}</TableHead>
                <TableHead>{t('common.created')}</TableHead>
                <TableHead className="w-[50px]"></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center py-8">
                    <Loader2 className="h-6 w-6 animate-spin mx-auto" />
                  </TableCell>
                </TableRow>
              ) : organizations.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center py-8 text-muted-foreground">
                    {t('organizations.noOrganizationsYetClickAdd')}
                  </TableCell>
                </TableRow>
              ) : (
                organizations.map((org) => (
                  <TableRow key={org.id}>
                    <TableCell>
                      <Link
                        href={`/organizations/${org.id}`}
                        className="font-medium hover:text-primary"
                      >
                        {org.name}
                      </Link>
                      {org.description && (
                        <p className="text-xs text-muted-foreground">{org.description}</p>
                      )}
                    </TableCell>
                    <TableCell>
                      {org.domain ? (
                        <Badge variant="outline" className="text-xs">
                          <Globe className="h-3 w-3 mr-1" />
                          {org.domain}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground text-xs">{t('organizations.noDomainSet')}</span>
                      )}
                    </TableCell>
                    <TableCell>{org.asset_count || 0}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1">
                        {(org.critical_count || 0) > 0 && (
                          <Badge variant="destructive" className="text-xs">
                            {org.critical_count} C
                          </Badge>
                        )}
                        {(org.high_count || 0) > 0 && (
                          <Badge className="text-xs bg-orange-500">
                            {org.high_count} H
                          </Badge>
                        )}
                        {(org.medium_count || 0) > 0 && (
                          <Badge className="text-xs bg-yellow-500 text-black">
                            {org.medium_count} M
                          </Badge>
                        )}
                        {(org.vulnerability_count || 0) === 0 && (
                          <span className="text-muted-foreground text-xs">{t('severity.none')}</span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {formatDate(org.created_at)}
                    </TableCell>
                    <TableCell>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon">
                            <MoreHorizontal className="h-4 w-4" />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem asChild>
                            <Link href={`/organizations/${org.id}`}>
                              <Edit className="h-4 w-4 mr-2" />
                              {t('common.viewDetails')}
                            </Link>
                          </DropdownMenuItem>
                          <DropdownMenuItem
                            className="text-destructive"
                            onClick={() => handleDelete(org.id)}
                          >
                            <Trash2 className="h-4 w-4 mr-2" />
                            {t('common.delete')}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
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














