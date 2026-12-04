import type { ReactNode } from "react";

export function Card({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border bg-card p-3 ${className}`}>
      {title && <h2 className="mb-2 text-xs font-medium text-muted-foreground">{title}</h2>}
      {children}
    </section>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div role="alert" className="rounded-md border border-down/40 bg-down/10 px-3 py-2 text-sm">
      {message}
    </div>
  );
}

export function Loading() {
  return <p className="text-sm text-muted-foreground">Loading…</p>;
}

export const inputCls =
  "h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm text-foreground placeholder:text-muted-foreground focus:border-branch focus:outline-hidden focus:ring-[3px] focus:ring-branch/50 dark:bg-input/30";

export const btnCls =
  "rounded-md bg-foreground px-3 py-1.5 text-sm font-medium text-background hover:bg-foreground/90 disabled:opacity-50 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-branch focus-visible:ring-offset-2 focus-visible:ring-offset-background";

export const btnGhostCls =
  "rounded-md border border-input px-3 py-1.5 text-sm hover:bg-accent focus:outline-hidden focus-visible:ring-2 focus-visible:ring-branch";

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm font-medium">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted-foreground">{hint}</span>}
    </label>
  );
}

export function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-center gap-2 text-sm">
      <input type="checkbox" className="h-4 w-4 accent-branch" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
  );
}
