import type { ReactNode } from "react";
import "./globals.css";

export const metadata = { title: "@tbdhdev/auth-magic-link + Next.js" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <main>
          <h1>@tbdhdev/auth-magic-link</h1>
          {children}
        </main>
      </body>
    </html>
  );
}
