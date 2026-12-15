'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/utils';
import {
  LayoutDashboard,
  Building2,
  Globe,
  Shield,
  Camera,
  ScanLine,
  Network,
  Settings,
  LogOut,
  ChevronLeft,
  ChevronRight,
  Search,
  Users,
  ServerCrash,
  CalendarClock,
  Wrench,
  FileText,
  GitBranch,
  GitFork,
  MessageSquare,
  Crosshair,
  Plug,
  Radio,
  FileCode,
  ShieldOff,
  Workflow,
  ScrollText,
  KeyRound,
  Activity,
  ArrowLeftRight,
  Terminal,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useAuth } from '@/store/auth';
import { useState } from 'react';
import { useI18n, type MessageKey } from '@/i18n';
import { LanguageSwitcher } from '@/components/i18n/LanguageSwitcher';

interface NavItem {
  label: MessageKey;
  href: string;
  icon: typeof Users;
  superuserOnly?: boolean;
}

interface NavGroup {
  label: MessageKey;
  items: NavItem[];
}

const navigationGroups: NavGroup[] = [
  {
    label: 'nav.group.overview',
    items: [
      { label: 'nav.dashboard', href: '/dashboard', icon: LayoutDashboard },
      { label: 'nav.organizations', href: '/organizations', icon: Building2 },
      { label: 'nav.assets', href: '/assets', icon: Globe },
      { label: 'nav.inventory', href: '/inventory', icon: ServerCrash },
      { label: 'nav.graph', href: '/graph', icon: GitBranch },
    ],
  },
  {
    label: 'nav.group.exposure',
    items: [
      { label: 'nav.findings', href: '/findings', icon: Shield },
      { label: 'nav.attacks', href: '/attacks', icon: GitFork },
      { label: 'nav.vulnerabilityIntel', href: '/vulnerability-intel', icon: Radio },
      { label: 'nav.detectionCoverage', href: '/nuclei-templates', icon: FileCode },
      { label: 'nav.detectionPatterns', href: '/detection-patterns', icon: ShieldOff },
      { label: 'nav.exceptions', href: '/exceptions', icon: FileText },
      { label: 'nav.remediation', href: '/remediation', icon: Wrench },
    ],
  },
  {
    label: 'nav.group.operations',
    items: [
      { label: 'nav.screenshots', href: '/screenshots', icon: Camera },
      { label: 'nav.scans', href: '/scans', icon: ScanLine },
      { label: 'nav.loom', href: '/workflows', icon: Workflow },
      { label: 'nav.schedules', href: '/schedules', icon: CalendarClock },
      { label: 'nav.ports', href: '/ports', icon: Network },
      { label: 'nav.discovery', href: '/discovery', icon: Search },
      { label: 'nav.agents', href: '/agent', icon: MessageSquare },
      { label: 'nav.toolAnalytics', href: '/agent/analytics', icon: Activity },
      { label: 'nav.orgTraffic', href: '/agent/traffic', icon: ArrowLeftRight },
      { label: 'nav.pentest', href: '/pentest', icon: Crosshair },
      { label: 'nav.integrations', href: '/integrations', icon: Plug },
    ],
  },
];

const adminNavigation: NavItem[] = [
  { label: 'nav.users', href: '/users', icon: Users },
  { label: 'nav.roles', href: '/roles', icon: KeyRound },
  { label: 'nav.auditLog', href: '/audit', icon: ScrollText },
  { label: 'nav.backendLogs', href: '/admin/logs', icon: Terminal, superuserOnly: true },
  { label: 'nav.settings', href: '/settings', icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(false);
  const { t } = useI18n();

  return (
    <div
      className={cn(
        'flex flex-col h-screen bg-card border-r border-border transition-all duration-300',
        collapsed ? 'w-16' : 'w-64'
      )}
    >
      {/* Logo */}
      <div className="flex items-center justify-between h-16 px-3 border-b border-border">
        <div className="flex items-center gap-3 min-w-0">
          {/* Lion head — using pre-cropped favicon.png (clean square, no text) */}
          <div className="relative shrink-0">
            <div className="w-9 h-9 rounded-lg overflow-hidden ring-1 ring-primary/40 shadow-[0_0_14px_hsl(213,100%,62%,0.35)]">
              <img
                src="/favicon.png"
                alt={t('app.brand')}
                className="w-full h-full object-cover"
              />
            </div>
            {/* Online indicator dot */}
            <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-primary border-2 border-background shadow-[0_0_6px_hsl(213,100%,62%,0.8)]" />
          </div>

          {!collapsed && (
            <div className="flex flex-col min-w-0">
              <span className="font-bold text-sm tracking-wider leading-tight page-title">
                JUDAH SECURITY
              </span>
              <span className="text-[9px] text-primary/60 tracking-[0.2em] uppercase leading-tight">
                {t('app.platform')}
              </span>
            </div>
          )}
        </div>

        <Button
          variant="ghost"
          size="icon"
          onClick={() => setCollapsed(!collapsed)}
          aria-label={collapsed ? t('shell.expandSidebar') : t('shell.collapseSidebar')}
          title={collapsed ? t('shell.expandSidebar') : t('shell.collapseSidebar')}
          className="ml-auto shrink-0 h-8 w-8"
        >
          {collapsed ? (
            <ChevronRight className="h-4 w-4" />
          ) : (
            <ChevronLeft className="h-4 w-4" />
          )}
        </Button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-2 py-4 overflow-y-auto">
        {navigationGroups.map((group, groupIndex) => (
          <div key={group.label} className={cn(groupIndex > 0 && 'mt-5')}>
            {!collapsed ? (
              <p className="mb-1.5 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-muted-foreground/65">
                {t(group.label)}
              </p>
            ) : groupIndex > 0 ? (
              <div className="mx-3 mb-3 border-t border-border" />
            ) : null}
            <div className="space-y-1">
              {group.items.map((item) => {
                const isActive = pathname === item.href
                  || (pathname.startsWith(`${item.href}/`) && !(item.href === '/agent' && (pathname.startsWith('/agent/analytics') || pathname.startsWith('/agent/traffic'))))
                  || (item.href === '/agent' && (pathname === '/prowl' || pathname === '/oracle'));
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={cn(
                      'flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-all duration-150',
                      isActive
                        ? 'bg-primary/15 text-primary border border-primary/25 shadow-[0_0_12px_hsl(213,100%,62%,0.12)]'
                        : 'text-foreground/90 hover:bg-muted/80 hover:text-foreground border border-transparent'
                    )}
                    title={collapsed ? t(item.label) : undefined}
                  >
                    <item.icon className={cn('h-5 w-5 shrink-0', isActive ? 'text-primary drop-shadow-[0_0_6px_hsl(213,100%,62%,0.8)]' : 'text-primary/40')} />
                    {!collapsed && <span>{t(item.label)}</span>}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}

        {user?.role === 'admin' && (
          <>
            <div className={cn('pt-4 pb-2', !collapsed && 'px-3')}>
              {!collapsed && (
                <span className="text-xs font-semibold uppercase text-primary/50 tracking-widest">
                  {t('nav.group.admin')}
                </span>
              )}
              {collapsed && <div className="border-t border-border" />}
            </div>
            {adminNavigation.filter((item) => !item.superuserOnly || user?.is_superuser).map((item) => {
              const isActive = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    'flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-all duration-150',
                    isActive
                      ? 'bg-primary/15 text-primary border border-primary/25 shadow-[0_0_12px_hsl(213,100%,62%,0.12)]'
                      : 'text-foreground/90 hover:bg-muted/80 hover:text-foreground border border-transparent'
                  )}
                >
                  <item.icon className={cn('h-5 w-5 shrink-0', isActive ? 'text-primary drop-shadow-[0_0_6px_hsl(213,100%,62%,0.8)]' : 'text-primary/40')} />
                  {!collapsed && <span>{t(item.label)}</span>}
                </Link>
              );
            })}
          </>
        )}
      </nav>

      {/* User section */}
      <div className="border-t border-border p-4">
        {!collapsed && <LanguageSwitcher compact className="-ml-2 mb-2" />}
        {!collapsed ? (
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-full bg-muted flex items-center justify-center">
              <span className="text-sm font-medium">
                {user?.full_name?.charAt(0) || user?.email?.charAt(0) || 'U'}
              </span>
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-medium truncate">{user?.full_name || user?.email}</p>
              <p className="text-xs text-primary/60 capitalize">{user?.role}</p>
            </div>
            <Button variant="ghost" size="icon" onClick={() => logout()} aria-label={t('shell.signOut')} title={t('shell.signOut')}>
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        ) : (
          <Button variant="ghost" size="icon" onClick={() => logout()} className="w-full" aria-label={t('shell.signOut')} title={t('shell.signOut')}>
            <LogOut className="h-4 w-4" />
          </Button>
        )}
      </div>
    </div>
  );
}
