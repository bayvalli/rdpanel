import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, ExternalLink, Laptop, Loader2, LogOut, Plus, Trash2 } from "lucide-react";
import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { ApiError, saveBlob } from "@/api/client";
import { vpnApi, vpnKey, type VPNPeer, type VPNStatus } from "@/api/vpn";
import { ConfirmDialog, CopyButton, EmptyState, ErrorState, Field, Mono, OnlineDot, PageHeader, RelativeTime, useToastError } from "@/components";
import { QrCanvas } from "@/components/QrCanvas";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton, Switch } from "@/components/ui/misc";
import { clientConfig, configFileName, newKeyPair, serverAddress } from "@/lib/wireguard";

/** WireGuard renews a session every two minutes while it is in use. */
const CONNECTED_MS = 3 * 60_000;

/** Runs a change and puts the returned state into the cache. */
function useVpnMutation<V>(fn: (v: V) => Promise<VPNStatus>, onDone?: () => void) {
  const qc = useQueryClient();
  const toastError = useToastError();
  return useMutation({
    mutationFn: fn,
    onSuccess: (s) => {
      qc.setQueryData(vpnKey, s);
      onDone?.();
    },
    // Field errors are shown at their field.
    onError: (err) => {
      if (!(err instanceof ApiError && err.fields)) toastError(err);
      return qc.invalidateQueries({ queryKey: vpnKey });
    },
  });
}

type VpnField = "endpoint" | "listen_port" | "address" | "name" | "public_key" | "hostname";

/** Translated messages for the fields the server refused. */
function useFieldErrors(err: unknown): Partial<Record<VpnField, string>> {
  const { t } = useTranslation();
  const fields = err instanceof ApiError ? (err.fields ?? {}) : {};
  return Object.fromEntries(Object.keys(fields).map((f) => [f, t(`vpn.invalid.${f}`, { defaultValue: fields[f] })]));
}

function StatusBadge({ enabled, running, connecting }: { enabled: boolean; running: boolean; connecting?: boolean }) {
  const { t } = useTranslation();
  if (!enabled) return <Badge variant="outline">{t("vpn.status.off")}</Badge>;
  if (running && connecting) return <Badge variant="secondary">{t("vpn.tailscale.waiting")}</Badge>;
  return running ? <Badge variant="success">{t("vpn.status.on")}</Badge> : <Badge variant="destructive">{t("vpn.status.failed")}</Badge>;
}

function Notice({ children }: { children: ReactNode }) {
  return (
    <div role="status" className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
      <div className="min-w-0 space-y-1 break-words">{children}</div>
    </div>
  );
}

/** The address to enter as "API server" in RustDesk. */
function ApiServer({ url }: { url: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center gap-x-2 text-sm">
      <span className="text-muted-foreground">{t("vpn.apiServer")}</span>
      <Mono className="break-all">{url}</Mono>
      <CopyButton value={url} />
    </div>
  );
}

function VpnCard({
  title,
  description,
  enabled,
  running,
  connecting,
  error,
  pending,
  onToggle,
  children,
}: {
  title: string;
  description: string;
  enabled: boolean;
  running: boolean;
  connecting?: boolean;
  error: string | null;
  pending: boolean;
  onToggle: (on: boolean) => void;
  children: ReactNode;
}) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2 text-base">
            {title}
            <StatusBadge enabled={enabled} running={running} connecting={connecting} />
          </CardTitle>
          <CardDescription>{description}</CardDescription>
        </div>
        <Switch checked={enabled} disabled={pending} onCheckedChange={onToggle} aria-label={title} />
      </CardHeader>
      <CardContent className="space-y-5">
        {enabled && error && <Notice>{error}</Notice>}
        {children}
      </CardContent>
    </Card>
  );
}

// ---- WireGuard ----

function WireGuardCard({ s }: { s: VPNStatus }) {
  const { t } = useTranslation();
  const wg = s.wireguard;
  const [confirmOff, setConfirmOff] = useState(false);
  const [draft, setDraft] = useState<{ endpoint: string; port: string; address: string } | null>(null);
  const update = useVpnMutation(vpnApi.updateWireGuard, () => {
    setDraft(null);
    setConfirmOff(false);
  });
  const errors = useFieldErrors(update.error);
  const d = draft ?? { endpoint: wg.endpoint, port: String(wg.listen_port), address: wg.address };
  const edit = (patch: Partial<typeof d>) => setDraft({ ...d, ...patch });
  const body = { endpoint: d.endpoint.trim(), listen_port: Number(d.port) || 0, address: d.address.trim() };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    update.mutate(body);
  };

  return (
    <VpnCard
      title="WireGuard"
      description={t("vpn.wireguard.description")}
      enabled={wg.enabled}
      running={wg.running}
      error={wg.error}
      pending={update.isPending}
      onToggle={(on) => {
        if (on) update.mutate({ ...body, enabled: true });
        else if (wg.peers.length > 0) setConfirmOff(true);
        else update.mutate({ enabled: false });
      }}
    >
      {wg.running && wg.diagnosis && wg.diagnosis !== "ok" && (wg.diagnosis !== "no_packets" || wg.peers.length > 0) && (
        <Notice>
          <p>{t(`vpn.diagnosis.${wg.diagnosis}`, { port: wg.listen_port })}</p>
          {wg.diagnosis === "no_packets" && <Mono className="block">sudo ufw allow {wg.listen_port}/udp</Mono>}
        </Notice>
      )}

      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_7rem_11rem]">
          <Field label={t("vpn.wireguard.endpoint")} htmlFor="wg-endpoint" error={errors.endpoint} hint={t("vpn.wireguard.endpointHint")}>
            <Input
              id="wg-endpoint"
              value={d.endpoint}
              onChange={(e) => edit({ endpoint: e.target.value })}
              aria-invalid={!!errors.endpoint}
              autoCapitalize="none"
              spellCheck={false}
            />
          </Field>
          <Field label={t("vpn.wireguard.port")} htmlFor="wg-port" error={errors.listen_port}>
            <Input
              id="wg-port"
              inputMode="numeric"
              value={d.port}
              onChange={(e) => edit({ port: e.target.value })}
              aria-invalid={!!errors.listen_port}
            />
          </Field>
          <Field label={t("vpn.wireguard.address")} htmlFor="wg-address" error={errors.address}>
            <Input id="wg-address" value={d.address} onChange={(e) => edit({ address: e.target.value })} aria-invalid={!!errors.address} spellCheck={false} />
          </Field>
        </div>
        {draft && (
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={update.isPending}>
              {t("common.save")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setDraft(null);
                update.reset();
              }}
            >
              {t("common.discard")}
            </Button>
          </div>
        )}
      </form>

      {wg.enabled && wg.public_key && (
        <>
          <ApiServer url={s.https?.expires_at ? `https://${s.https.host}` : `http://${serverAddress(wg)}:${s.http_port}`} />
          {s.https &&
            (s.https.error ? (
              <Notice>
                <p>{t("vpn.https.failed", { host: s.https.host })}</p>
                <p className="text-xs text-muted-foreground">{s.https.error}</p>
              </Notice>
            ) : (
              !s.https.expires_at && <p className="text-sm text-muted-foreground">{t("vpn.https.waiting", { host: s.https.host })}</p>
            ))}
          <Devices s={s} />
        </>
      )}

      <ConfirmDialog
        open={confirmOff}
        onOpenChange={setConfirmOff}
        title={t("vpn.wireguard.offTitle")}
        description={t("vpn.wireguard.offHint")}
        confirmLabel={t("vpn.turnOff")}
        destructive
        pending={update.isPending}
        onConfirm={() => update.mutate({ enabled: false })}
      />
    </VpnCard>
  );
}

function Devices({ s }: { s: VPNStatus }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<VPNPeer | null>(null);
  const remove = useMutation({
    mutationFn: vpnApi.removePeer,
    onSuccess: () => {
      setRemoving(null);
      return qc.invalidateQueries({ queryKey: vpnKey });
    },
    onError: toastError,
  });
  const peers = s.wireguard.peers;
  const add = (
    <Button size="sm" onClick={() => setAdding(true)}>
      <Plus />
      {t("vpn.devices.add")}
    </Button>
  );

  return (
    <section aria-labelledby="vpn-devices" className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <h3 id="vpn-devices" className="text-sm font-semibold">
          {t("vpn.devices.title")}
        </h3>
        {peers.length > 0 && add}
      </div>
      {peers.length === 0 ? (
        <EmptyState icon={Laptop} title={t("vpn.devices.empty")} description={t("vpn.devices.emptyHint")} action={add} className="rounded-md border py-8" />
      ) : (
        <ul className="divide-y rounded-md border">
          {peers.map((p) => (
            <li key={p.id} className="flex items-center gap-3 px-3 py-2">
              <OnlineDot online={!!p.last_handshake_at && Date.now() - Date.parse(p.last_handshake_at) < CONNECTED_MS} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate font-medium">{p.name}</span>
                  {p.current && <Badge variant="secondary">{t("vpn.devices.current")}</Badge>}
                </div>
                <div className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                  <Mono className="text-xs">{p.address}</Mono>
                  <span>
                    {p.last_handshake_at ? (
                      <>
                        {t("vpn.devices.lastSeen")} <RelativeTime iso={p.last_handshake_at} />
                      </>
                    ) : (
                      t("vpn.devices.never")
                    )}
                  </span>
                </div>
              </div>
              <Button
                variant="ghost"
                size="icon"
                disabled={p.current}
                title={p.current ? t("errors.vpn_self_lockout") : t("vpn.devices.remove", { name: p.name })}
                aria-label={t("vpn.devices.remove", { name: p.name })}
                onClick={() => setRemoving(p)}
              >
                <Trash2 className="text-destructive" />
              </Button>
            </li>
          ))}
        </ul>
      )}
      {adding && <AddDeviceDialog s={s} onClose={() => setAdding(false)} />}
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={t("vpn.devices.removeTitle", { name: removing?.name ?? "" })}
        description={t("vpn.devices.removeHint")}
        confirmLabel={t("common.delete")}
        destructive
        pending={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing.id)}
      />
    </section>
  );
}

/** Asks for a name, then shows the configuration once. Mounted per device, so the private key goes with it. */
function AddDeviceDialog({ s, onClose }: { s: VPNStatus; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const [name, setName] = useState("");
  const [ownKey, setOwnKey] = useState(false);
  const [publicKey, setPublicKey] = useState("");
  const [config, setConfig] = useState<string | null>(null);
  // Not the mutation's result: the query client keeps that after the dialog is gone.
  const privateKey = useRef<string | undefined>(undefined);

  const add = useMutation({
    mutationFn: () => {
      const pair = ownKey ? null : newKeyPair();
      privateKey.current = pair?.privateKey;
      return vpnApi.addPeer({ name: name.trim(), public_key: pair?.publicKey ?? publicKey.trim() });
    },
    onSuccess: (peer) => {
      setConfig(clientConfig(s.wireguard, peer.address, privateKey.current));
      return qc.invalidateQueries({ queryKey: vpnKey });
    },
    onError: (err) => {
      if (!(err instanceof ApiError && err.fields)) toastError(err);
    },
  });
  const errors = useFieldErrors(add.error);

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        className={config === null ? "sm:max-w-[460px]" : "sm:max-w-2xl"}
        closeLabel={t("common.close")}
        // The configuration is shown only once: a stray click must not lose it.
        onInteractOutside={(e) => config && e.preventDefault()}
      >
        {config === null ? (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>{t("vpn.devices.add")}</DialogTitle>
              <DialogDescription>{t("vpn.add.hint")}</DialogDescription>
            </DialogHeader>
            <Field label={t("vpn.add.name")} htmlFor="vpn-name" error={errors.name}>
              <Input
                id="vpn-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="MacBook"
                maxLength={64}
                autoFocus
                required
                aria-invalid={!!errors.name}
              />
            </Field>
            <div className="flex items-center justify-between gap-3">
              <label htmlFor="vpn-own-key" className="text-sm">
                {t("vpn.add.ownKey")}
              </label>
              <Switch id="vpn-own-key" checked={ownKey} onCheckedChange={setOwnKey} />
            </div>
            {ownKey && (
              <Field label={t("vpn.add.publicKey")} htmlFor="vpn-key" error={errors.public_key} hint={t("vpn.add.publicKeyHint")}>
                <Input
                  id="vpn-key"
                  className="font-mono"
                  value={publicKey}
                  onChange={(e) => setPublicKey(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  required
                  aria-invalid={!!errors.public_key}
                />
              </Field>
            )}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={add.isPending}>
                {add.isPending && <Loader2 className="animate-spin" />}
                {t("common.add")}
              </Button>
            </DialogFooter>
          </form>
        ) : (
          <div className="space-y-4">
            <DialogHeader>
              <DialogTitle>{t("vpn.ready.title", { name: name.trim() })}</DialogTitle>
              <DialogDescription>{ownKey ? t("vpn.ready.ownKeyHint") : t("vpn.ready.hint")}</DialogDescription>
            </DialogHeader>
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-stretch">
              {!ownKey && (
                <div className="shrink-0">
                  <QrCanvas value={config} size={224} label={t("vpn.ready.qr")} />
                </div>
              )}
              <pre className="w-full min-w-0 flex-1 whitespace-pre-wrap break-all rounded-md border bg-muted p-3 font-mono text-xs">{config}</pre>
            </div>
            <DialogFooter className="items-center">
              <CopyButton value={config}>{t("common.copy")}</CopyButton>
              {!ownKey && (
                <Button variant="outline" onClick={() => saveBlob(new Blob([config], { type: "application/octet-stream" }), configFileName(name))}>
                  <Download />
                  {t("vpn.ready.download")}
                </Button>
              )}
              <Button onClick={onClose}>{t("common.done")}</Button>
            </DialogFooter>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ---- Tailscale ----

function TailscaleCard({ s }: { s: VPNStatus }) {
  const { t } = useTranslation();
  const ts = s.tailscale;
  const [hostname, setHostname] = useState<string | null>(null);
  const [confirmLogout, setConfirmLogout] = useState(false);
  const update = useVpnMutation(vpnApi.updateTailscale, () => setHostname(null));
  const logout = useVpnMutation(
    () => vpnApi.logoutTailscale(),
    () => setConfirmLogout(false),
  );
  const errors = useFieldErrors(update.error);
  const name = hostname ?? ts.hostname;
  const connected = ts.state === "Running";
  const host = ts.dns_name || ts.ips[0];

  return (
    <VpnCard
      title="Tailscale"
      description={t("vpn.tailscale.description")}
      enabled={ts.enabled}
      running={ts.running}
      connecting={!connected}
      error={ts.error}
      pending={update.isPending}
      onToggle={(on) => update.mutate(on ? { enabled: true, hostname: name } : { enabled: false })}
    >
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          update.mutate({ hostname: name });
        }}
      >
        <Field label={t("vpn.tailscale.hostname")} htmlFor="ts-name" error={errors.hostname} className="w-full sm:w-64">
          <Input
            id="ts-name"
            value={name}
            onChange={(e) => setHostname(e.target.value)}
            aria-invalid={!!errors.hostname}
            autoCapitalize="none"
            spellCheck={false}
          />
        </Field>
        {hostname !== null && hostname !== ts.hostname && (
          <Button type="submit" size="sm" disabled={update.isPending}>
            {t("common.save")}
          </Button>
        )}
      </form>

      {ts.running &&
        (connected && host ? (
          <ApiServer url={`http://${host}:${s.http_port}`} />
        ) : ts.login_url ? (
          <div className="space-y-2">
            <p className="text-sm text-muted-foreground">{t("vpn.tailscale.loginHint")}</p>
            <Button asChild size="sm">
              <a href={ts.login_url} target="_blank" rel="noreferrer">
                <ExternalLink />
                {t("vpn.tailscale.login")}
              </a>
            </Button>
          </div>
        ) : (
          <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
            <Loader2 className="h-4 w-4 animate-spin" />
            {ts.state === "NeedsMachineAuth" ? t("vpn.tailscale.approve") : t("vpn.tailscale.waiting")}
          </p>
        ))}

      {connected && (
        <Button size="sm" variant="outline" onClick={() => setConfirmLogout(true)} disabled={s.via === "tailscale"}>
          <LogOut />
          {t("vpn.tailscale.logout")}
        </Button>
      )}
      <ConfirmDialog
        open={confirmLogout}
        onOpenChange={setConfirmLogout}
        title={t("vpn.tailscale.logoutTitle")}
        description={t("vpn.tailscale.logoutHint")}
        confirmLabel={t("vpn.tailscale.logout")}
        destructive
        pending={logout.isPending}
        onConfirm={() => logout.mutate(undefined)}
      />
    </VpnCard>
  );
}

export function VpnPage() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: vpnKey, queryFn: vpnApi.get, refetchInterval: 5_000 });
  return (
    <div className="space-y-5">
      <PageHeader title={t("nav.vpn")} description={t("vpn.description")} />
      {q.data ? (
        <>
          <WireGuardCard s={q.data} />
          <TailscaleCard s={q.data} />
        </>
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <Skeleton className="h-64" />
          <Skeleton className="h-40" />
        </>
      )}
    </div>
  );
}
