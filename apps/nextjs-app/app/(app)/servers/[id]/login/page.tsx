import { redirect } from "next/navigation";
import { Suspense } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { getServer, getServers } from "@/lib/db/server";
import { getOidcErrorMessage, getOidcPublicConfig } from "@/lib/oidc";
import { SignInForm } from "./SignInForm";

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  return (
    <Suspense fallback={<LoginSkeleton />}>
      <LoginContent params={params} searchParams={searchParams} />
    </Suspense>
  );
}

async function LoginContent({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  const [{ id }, { error }] = await Promise.all([params, searchParams]);
  const server = await getServer({ serverId: id });
  const servers = await getServers();

  if (!server) {
    redirect("/not-found");
  }

  return (
    <SignInForm
      server={server}
      servers={servers}
      oidc={getOidcPublicConfig()}
      oidcError={getOidcErrorMessage(error)}
    />
  );
}

function LoginSkeleton() {
  return (
    <div className="flex h-screen w-full items-center justify-center px-4">
      <div className="mx-auto lg:min-w-[400px] space-y-4">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-4 w-64" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-24" />
      </div>
    </div>
  );
}
