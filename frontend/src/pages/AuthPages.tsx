import { zodResolver } from "@hookform/resolvers/zod";
import { ShieldCheck } from "lucide-react";
import * as React from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate } from "react-router-dom";
import { z } from "zod";
import { Field } from "@/components/common";
import { Logo } from "@/components/Logo";
import { Button, Card, CardContent, Input } from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";

function Shell({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center text-center">
          <Logo className="mb-3 size-12" />
          <h1 className="text-xl font-semibold">{title}</h1>
          <p className="text-muted-foreground mt-1 text-sm">{subtitle}</p>
        </div>
        <Card>
          <CardContent className="p-6">{children}</CardContent>
        </Card>
        <p className="text-muted-foreground mt-6 flex items-center justify-center gap-1.5 text-center text-xs">
          <ShieldCheck className="size-3.5" /> Only test APIs you own or are authorized to test.
        </p>
      </div>
    </div>
  );
}

const loginSchema = z.object({
  email: z.email("Enter a valid email"),
  password: z.string().min(1, "Password is required"),
});

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = React.useState<string | null>(null);
  const form = useForm<z.infer<typeof loginSchema>>({ resolver: zodResolver(loginSchema) });
  const onSubmit = form.handleSubmit(async (v) => {
    setError(null);
    try {
      await login(v.email, v.password);
      navigate("/");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Login failed");
    }
  });
  return (
    <Shell title="Sign in to APIShield" subtitle="Secure your APIs before attackers find the weaknesses.">
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <Field label="Email" htmlFor="email" error={form.formState.errors.email?.message}>
          <Input id="email" type="email" autoComplete="username" {...form.register("email")} />
        </Field>
        <Field label="Password" htmlFor="password" error={form.formState.errors.password?.message}>
          <Input
            id="password"
            type="password"
            autoComplete="current-password"
            {...form.register("password")}
          />
        </Field>
        {error ? (
          <p role="alert" className="text-sm text-red-400">
            {error}
          </p>
        ) : null}
        <Button type="submit" className="w-full" disabled={form.formState.isSubmitting}>
          {form.formState.isSubmitting ? "Signing in…" : "Sign in"}
        </Button>
        <p className="text-muted-foreground text-center text-xs">
          No account?{" "}
          <Link to="/register" className="text-primary hover:underline">
            Create a workspace
          </Link>
        </p>
      </form>
    </Shell>
  );
}

const registerSchema = z
  .object({
    full_name: z.string().max(200).optional(),
    workspace_name: z.string().min(1, "Workspace name is required").max(120),
    email: z.email("Enter a valid email"),
    password: z.string().min(12, "Use at least 12 characters").max(256),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "Passwords do not match" });

export function RegisterPage() {
  const { register: signup } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = React.useState<string | null>(null);
  const form = useForm<z.infer<typeof registerSchema>>({
    resolver: zodResolver(registerSchema),
    defaultValues: { workspace_name: "My workspace" },
  });
  const e = form.formState.errors;
  const onSubmit = form.handleSubmit(async ({ confirm: _c, ...v }) => {
    setError(null);
    try {
      await signup(v);
      navigate("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    }
  });
  return (
    <Shell title="Create your workspace" subtitle="The first account becomes the workspace administrator.">
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <Field label="Full name" htmlFor="full_name">
          <Input id="full_name" autoComplete="name" {...form.register("full_name")} />
        </Field>
        <Field label="Workspace" htmlFor="workspace_name" error={e.workspace_name?.message}>
          <Input id="workspace_name" {...form.register("workspace_name")} />
        </Field>
        <Field label="Email" htmlFor="reg-email" error={e.email?.message}>
          <Input id="reg-email" type="email" autoComplete="username" {...form.register("email")} />
        </Field>
        <Field
          label="Password"
          htmlFor="reg-password"
          error={e.password?.message}
          hint="At least 12 characters"
        >
          <Input
            id="reg-password"
            type="password"
            autoComplete="new-password"
            {...form.register("password")}
          />
        </Field>
        <Field label="Confirm password" htmlFor="reg-confirm" error={e.confirm?.message}>
          <Input id="reg-confirm" type="password" autoComplete="new-password" {...form.register("confirm")} />
        </Field>
        {error ? (
          <p role="alert" className="text-sm text-red-400">
            {error}
          </p>
        ) : null}
        <Button type="submit" className="w-full" disabled={form.formState.isSubmitting}>
          {form.formState.isSubmitting ? "Creating…" : "Create workspace"}
        </Button>
        <p className="text-muted-foreground text-center text-xs">
          Already have an account?{" "}
          <Link to="/login" className="text-primary hover:underline">
            Sign in
          </Link>
        </p>
        <p className="text-muted-foreground text-center text-[11px]">
          Password recovery is handled by your workspace administrator (no email service is configured).
        </p>
      </form>
    </Shell>
  );
}
