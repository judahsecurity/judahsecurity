import type { Metadata } from 'next';
import { Inter } from 'next/font/google';
import './globals.css';
import { SafeLinkGuard } from '@/components/SafeLinkGuard';
import { Toaster } from '@/components/ui/toaster';

const inter = Inter({ subsets: ['latin'] });

export const metadata: Metadata = {
  title: 'Judah Security ASM',
  description: 'Attack Surface Management Platform',
  icons: {
    icon: [
      { url: '/favicon.ico', sizes: 'any' },
      { url: '/favicon.png', type: 'image/png', sizes: '512x512' },
    ],
    shortcut: '/favicon.ico',
    apple: '/favicon.png',
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className={inter.className}>
        <SafeLinkGuard />
        {children}
        <Toaster />
      </body>
    </html>
  );
}














