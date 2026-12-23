/**
 * Integration tests: real router + query client + MSW handlers (the same mock API
 * used by `npm run dev:mock`) running in Node.
 */
import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { navigateExternal } from "@/api/auth";
import { setUnauthorizedHandler } from "@/api/client";
import { initI18n } from "@/i18n";
import { loginRedirect } from "@/lib/guards";
import * as hooks from "@/lib/hooks";
import { createQueryClient } from "@/lib/query";
import { ThemeProvider } from "@/lib/theme-provider";
import * as db from "@/mocks/data";
import { handlers } from "@/mocks/handlers";
import { createAppRouter } from "@/router";

vi.mock("@/api/auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/auth")>()),
  navigateExternal: vi.fn(),
}));

const server = setupServer(...handlers);

vi.setConfig({ testTimeout: 20_000 });

beforeAll(() => {
  localStorage.setItem("rdpanel-lang", "en");
  initI18n();
  document.cookie = "rdpanel_csrf=mock-csrf; path=/";
  server.listen({ onUnhandledRequest: "error" });
  // Node's fetch rejects relative URLs; resolve them against the jsdom origin.
  const patched = globalThis.fetch;
  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" && input.startsWith("/") ? new URL(input, window.location.origin) : input;
    if (init && "signal" in init) {
      const { signal: _s, ...rest } = init;
      return patched(url, rest);
    }
    return patched(url, init);
  });
});
afterEach(() => server.resetHandlers());
afterAll(() => {
  server.close();
  vi.unstubAllGlobals();
});

function loginAs(userId: number | null, { tour = false } = {}) {
  localStorage.setItem("rdpanel-mock-user", userId === null ? "" : String(userId));
  // The first-sign-in tour is a modal; most tests want the page behind it.
  for (const id of [1, 2, 3, 4, 5, 6, 7, 8]) {
    if (tour) localStorage.removeItem(`rdpanel-onboarding-seen:${id}`);
    else localStorage.setItem(`rdpanel-onboarding-seen:${id}`, "1");
  }
}

function renderApp(path: string) {
  const qc = createQueryClient();
  qc.setDefaultOptions({ queries: { retry: false, staleTime: 0 } });
  const router = createAppRouter(qc, createMemoryHistory({ initialEntries: [path] }));
  setUnauthorizedHandler(() => {
    qc.clear();
    void router.navigate(loginRedirect(router.state.location.href).options as Parameters<typeof router.navigate>[0]);
  });
  render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </ThemeProvider>,
  );
  return router;
}

describe("auth guard", () => {
  beforeEach(() => loginAs(1));

  it("sends anonymous visitors to /login and keeps a relative next", async () => {
    loginAs(null);
    const router = renderApp("/devices?online=true");
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/login");
    expect(router.state.location.search).toEqual({ next: "/devices?online=true" });
    // Identity providers from /auth/providers are offered; the button starts the
    // flow (POST /auth/oidc/{slug}/start) and leaves for the returned IdP URL.
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Continue with GitHub/ }));
    await waitFor(() => expect(navigateExternal).toHaveBeenCalledWith(expect.stringContaining("/auth/oidc/complete")));
  });

  it("signs in with password + TOTP and returns to next", async () => {
    loginAs(null);
    const user = userEvent.setup();
    const router = renderApp("/login?next=%2Fusers");
    await user.type(await screen.findByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "admin");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByText("Two-factor authentication")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Authentication code"), "000000");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The code is wrong or expired");

    await user.type(screen.getByLabelText("Authentication code"), "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/users"));
    expect(await screen.findByText("Maria Kuznetsova", undefined, { timeout: 5000 })).toBeInTheDocument();
  });

  it("signs in with password + e-mailed code", async () => {
    loginAs(null);
    const ivan = db.users.find((u) => u.username === "ivan")!;
    const saved = { ...ivan };
    Object.assign(ivan, { totp_enabled: false, email_verified: true, email_2fa_enabled: true });
    try {
      const user = userEvent.setup();
      const router = renderApp("/login");
      await user.type(await screen.findByLabelText("Username"), "ivan");
      await user.type(screen.getByLabelText("Password"), "ivan");
      await user.click(screen.getByRole("button", { name: "Sign in" }));
      expect(await screen.findByText(/sent to i\*\*\*n@example.com/)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Send a new code" }));
      expect(await screen.findByRole("status")).toHaveTextContent("A new code was sent");
      await user.type(screen.getByLabelText("E-mail code"), "246810");
      await user.click(screen.getByRole("button", { name: "Verify" }));
      await waitFor(() => expect(router.state.location.pathname).toBe("/"));
    } finally {
      Object.assign(ivan, saved);
    }
  });

  it("shows a validation error on wrong credentials", async () => {
    loginAs(null);
    const user = userEvent.setup();
    renderApp("/login");
    await user.type(await screen.findByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid username or password");
  });

  it("never follows an absolute next after login", async () => {
    loginAs(null);
    const user = userEvent.setup();
    const router = renderApp("/login?next=%2F%2Fevil.example%2F");
    await user.type(await screen.findByLabelText("Username"), "ivan");
    await user.type(screen.getByLabelText("Password"), "ivan");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.type(await screen.findByLabelText("Authentication code"), "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/"));
    expect(router.state.location.href).toBe("/");
  });

  it("forces 2FA enrolment when the account requires it", async () => {
    loginAs(null);
    const user = userEvent.setup();
    const router = renderApp("/login?next=%2Fmy%2Fdevices");
    await user.type(await screen.findByLabelText("Username"), "maria");
    await user.type(screen.getByLabelText("Password"), "maria");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/my/profile"));
    expect(await screen.findByText(/requires two-factor authentication/, undefined, { timeout: 5000 })).toBeInTheDocument();
  });

  it("keeps non-admins out of System pages and hides the System nav", async () => {
    loginAs(2);
    const router = renderApp("/users");
    expect(await screen.findByText("Access denied")).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/forbidden");
    expect(screen.queryByRole("link", { name: "Users" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "My devices" })).toBeInTheDocument();
  });

  it("redirects to /login when the session expires mid-use", async () => {
    const router = renderApp("/devices");
    expect(await screen.findByRole("table", undefined, { timeout: 5000 })).toBeInTheDocument();
    // A redirect can succeed even if a component crashes during the transition.
    const errors: ErrorEvent[] = [];
    const record = (event: ErrorEvent) => errors.push(event);
    window.addEventListener("error", record);
    try {
      loginAs(null);
      act(() => {
        void router.navigate({ to: "/users" });
      });
      await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
      expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
      expect(errors.map((event) => event.message)).toEqual([]);
    } finally {
      window.removeEventListener("error", record);
    }
  });
});

describe("about page", () => {
  it("shows version, update status and server details to admins", async () => {
    loginAs(1);
    renderApp("/about");
    expect(await screen.findByTestId("panel-version")).toHaveTextContent("v0.1.0");
    expect(screen.getByTestId("update-status")).toHaveTextContent("Version v0.2.0 is available.");
    expect(screen.getByText("Runtime")).toBeInTheDocument();
    expect(screen.getByText("version 7 (latest 7)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /GitHub repository/ })).toHaveAttribute("href", "https://github.com/bayvalli/rdpanel");
    expect(screen.getByTestId("sidebar-version")).toHaveTextContent("Version v0.1.0");
  });

  it("is available to users without server details", async () => {
    loginAs(2);
    const router = renderApp("/about");
    expect(await screen.findByTestId("panel-version")).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/about");
    expect(screen.getByRole("link", { name: /8b6f4907c1d2/ })).toHaveAttribute(
      "href",
      "https://github.com/bropines/rustdesk-server/tree/8b6f4907c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    );
    expect(screen.queryByText("Runtime")).not.toBeInTheDocument();
  });
});

describe("devices page", () => {
  beforeEach(() => loginAs(1));

  it("reflects table filters in the URL and the API query", async () => {
    const user = userEvent.setup();
    const seen: string[] = [];
    server.events.on("request:start", ({ request }) => {
      if (new URL(request.url).pathname === "/api/v1/admin/devices") seen.push(new URL(request.url).search);
    });
    const router = renderApp("/devices?online=false&page_size=25");
    expect(await screen.findByRole("table", undefined, { timeout: 5000 })).toBeInTheDocument();
    await waitFor(() => expect(seen.some((s) => s.includes("online=false") && s.includes("page_size=25"))).toBe(true));

    await user.type(screen.getByRole("searchbox"), "srv");
    await waitFor(() => expect(router.state.location.search).toMatchObject({ q: "srv", online: false, page_size: 25 }));
    await waitFor(() => expect(seen.some((s) => s.includes("q=srv"))).toBe(true));
    server.events.removeAllListeners();
  });
});

describe("client strategy options", () => {
  it.each(["Edit", "Duplicate"])("%s preserves every option outside the edited control", async (action) => {
    loginAs(1);
    const user = userEvent.setup();
    const options = {
      "enable-clipboard": "Y",
      "api-idle-heartbeat-interval-seconds": "120",
      "future-key": "",
      "unknown-mode": "custom",
    };
    const strategy = { id: 17, name: "Remote", note: "", is_default: true, device_count: 0, config_options: options };
    const path = "/api/v1/admin/strategies";
    const saved = vi.fn();
    const record = async ({ request }: { request: Request }) => {
      saved(request.method, new URL(request.url).pathname, await request.json());
      return HttpResponse.json(strategy);
    };
    server.use(
      http.get(path, () => HttpResponse.json({ items: [strategy] })),
      http.patch(path + "/:id", record),
      http.post(path, record),
    );
    renderApp("/server?tab=strategies");
    await screen.findByText("Remote", undefined, { timeout: 5000 });
    await user.click(screen.getByRole("button", { name: "More actions" }));
    await user.click(await screen.findByRole("menuitem", { name: action }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.click(dialog.getByRole("switch", { name: "Clipboard synchronization" }));
    await user.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saved).toHaveBeenCalledOnce());
    const copy = action === "Duplicate";
    expect(saved.mock.calls[0]).toEqual([
      copy ? "POST" : "PATCH",
      copy ? path : path + "/17",
      expect.objectContaining({ config_options: { ...options, "enable-clipboard": "N" }, is_default: !copy }),
    ]);
  });
});

describe("server → relays", () => {
  beforeEach(() => loginAs(1));

  it("lists relays with the computed rotation and issues an agent token", async () => {
    const user = userEvent.setup();
    renderApp("/server?tab=relays");
    expect(await screen.findByText("fra-1", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("partner")).toBeInTheDocument();
    expect(screen.getByText(/fra-1 ×3/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add relay" }));
    await user.click(await screen.findByRole("menuitem", { name: "Relay agent" }));
    await user.type(await screen.findByLabelText("Name"), "ams-3");
    await user.type(screen.getByLabelText("Public host"), "relay-nl.example.com");
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Enroll ams-3")).toBeInTheDocument();
    // One-line install is the default tab and carries the token.
    const tabs = screen.getAllByRole("tab").map((t) => t.textContent);
    expect(tabs).toEqual(["One-line install", "Docker run", "Compose"]);
    expect(screen.getByRole("tab", { name: "One-line install" })).toHaveAttribute("aria-selected", "true");
    const token = screen.getByText(/^[A-Za-z0-9]{43}$/).textContent ?? "";
    expect(
      screen.getByText(`curl -fsSL https://desk-api.example.com/agent/install.sh | sudo sh -s -- --token ${token}`),
    ).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent(/single use and expires 1 hour/);
    const panel = () => screen.getByRole("tabpanel");
    expect(within(panel()).getByRole("button", { name: "Copy" })).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Docker run" }));
    expect(within(panel()).getByText(/docker run -d --name rdpanel-relay --network host/)).toHaveTextContent(
      `RDPANEL_AGENT_ENROLL_TOKEN=${token}`,
    );
    expect(within(panel()).getByRole("button", { name: "Copy" })).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Compose" }));
    expect(within(panel()).getByText(/RDPANEL_AGENT_ENROLL_TOKEN/)).toHaveTextContent(token);
  });

  it("manages CIDR prefix routing rules", async () => {
    const user = userEvent.setup();
    renderApp("/server?tab=relays");
    expect(await screen.findByText("192.168.1.0/24", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("10.0.0.0/8")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Add rule" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    await user.type(screen.getByLabelText("CIDR prefix"), "172.16.0.0/16");
    await user.type(screen.getByLabelText("Comment"), "Branch office");
    await user.click(screen.getByRole("button", { name: "Add" }));

    expect(await screen.findByText("172.16.0.0/16")).toBeInTheDocument();
    expect(screen.getByText("Branch office")).toBeInTheDocument();

    // Import country preset
    await user.click(screen.getByRole("button", { name: "Add rule" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Country preset" }));
    await user.click(screen.getByRole("button", { name: "Import country prefixes" }));
    expect(await screen.findByText("95.165.0.0/16")).toBeInTheDocument();
  });
});

describe("server → federation", () => {
  beforeEach(() => loginAs(1));

  it("labels imported relays as visibility only and asks for the peer's federation token", async () => {
    const user = userEvent.setup();
    renderApp("/server?tab=federation");
    expect((await screen.findAllByText("ams-eu-panel", undefined, { timeout: 5000 })).length).toBeGreaterThan(0);
    expect(screen.getByText(/for visibility only: they are not added to this panel's relay rotation/)).toBeInTheDocument();
    expect(screen.getByText("Sync failed")).toBeInTheDocument();
    expect(screen.getByText("peer unreachable")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Add peer" })[0]!);
    const dialog = await screen.findByRole("dialog");
    const token = within(dialog).getByLabelText("Peer federation token");
    expect(token).toHaveAttribute("placeholder", "The peer's RDPANEL_FEDERATION_TOKEN");
    expect(within(dialog).getByText(/It is not an admin API token/)).toBeInTheDocument();
  });

  it("explains how to enable federation when it is off", async () => {
    server.use(
      http.get("/api/v1/admin/federation/peers", () =>
        HttpResponse.json({ error: { code: "federation_disabled", message: "federation is disabled" } }, { status: 503 }),
      ),
    );
    renderApp("/server?tab=federation");
    expect(await screen.findByText("Federation is off", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText(/RDPANEL_FEDERATION_ENABLED=true/)).toBeInTheDocument();
  });
});

describe("server → logs", () => {
  beforeEach(() => loginAs(1));

  it("shows buffered hbbs/hbbr/panel lines and filters by source", async () => {
    const user = userEvent.setup();
    renderApp("/server?tab=logs");
    expect(await screen.findByText("Listening on tcp :21117", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("Listening on tcp/udp [::]:21116")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^hbbr/ }));
    await waitFor(() => expect(screen.queryByText("Listening on tcp/udp [::]:21116")).not.toBeInTheDocument());
    expect(screen.getByText("Listening on tcp :21117")).toBeInTheDocument();
    expect(screen.getByText(/Keys, tokens and passwords are redacted/)).toBeInTheDocument();
  });
});

describe("profile → API tokens", () => {
  beforeEach(() => loginAs(1));

  it("creates a token, shows it once and revokes it", async () => {
    const user = userEvent.setup();
    renderApp("/my/profile");
    await user.click(await screen.findByRole("tab", { name: "API & MCP" }, { timeout: 5000 }));
    expect(await screen.findByText("backup script", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("rdp_7Hq2xK…")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create token" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Name"), "ci deploy");
    // Any lifetime in days, not only presets.
    const days = within(dialog).getByLabelText("Expires");
    await user.clear(days);
    await user.type(days, "4000");
    expect(within(dialog).getByRole("button", { name: "Create" })).toBeDisabled();
    await user.clear(days);
    await user.type(days, "14");
    await user.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await within(dialog).findByText(/^rdp_[A-Za-z0-9]{40}$/)).toBeInTheDocument();
    expect(within(dialog).getByRole("note")).toHaveTextContent(/only time the token is shown/);
    expect(within(dialog).getByRole("button", { name: "Copy" })).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(await screen.findByText("ci deploy")).toBeInTheDocument();
    // The secret is not in the list.
    expect(screen.queryByText(/^rdp_[A-Za-z0-9]{40}$/)).not.toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Revoke" })[0]!);
    const confirm = await screen.findByRole("alertdialog");
    expect(confirm).toHaveTextContent("Revoke token “ci deploy”?");
    await user.click(within(confirm).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(screen.queryByText("ci deploy")).not.toBeInTheDocument());
    expect(screen.getByText("backup script")).toBeInTheDocument();
  });
});

describe("users → service accounts", () => {
  beforeEach(() => loginAs(1));

  it("creates a service account without password or admin role and issues it a token", async () => {
    const user = userEvent.setup();
    renderApp("/users");
    await user.click(await screen.findByRole("button", { name: "New user" }, { timeout: 5000 }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("Password")).toBeInTheDocument();
    await user.click(within(dialog).getByLabelText(/^Service account/));
    expect(within(dialog).queryByLabelText("Password")).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText("Require 2FA")).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("Username"), "rdmcp-agent");
    await user.click(within(dialog).getByRole("button", { name: "Create" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    const drawer = await screen.findByRole("dialog");
    expect(await within(drawer).findByText("Service")).toBeInTheDocument();
    await user.click(within(drawer).getByRole("tab", { name: "Security" }));
    expect(within(drawer).queryByRole("button", { name: "Reset password" })).not.toBeInTheDocument();
    await user.click(within(drawer).getByRole("button", { name: "Issue token" }));
    const issue = (await screen.findAllByRole("dialog")).at(-1)!;
    expect(issue).toHaveTextContent("API token for rdmcp-agent");
    await user.type(within(issue).getByLabelText("Name"), "rdmcp");
    await user.click(within(issue).getByRole("button", { name: "Create" }));
    expect(await within(issue).findByText(/^rdp_[A-Za-z0-9]{40}$/)).toBeInTheDocument();
    await user.click(within(issue).getByRole("button", { name: "Done" }));
    expect(await within(drawer).findByText("rdmcp")).toBeInTheDocument();
  });
});

describe("approvals", () => {
  beforeEach(() => loginAs(1));

  it("shows the pending queue with a count in the sidebar and approves a request", async () => {
    const user = userEvent.setup();
    renderApp("/approvals");
    const card = await screen.findByTestId("approval", undefined, { timeout: 5000 });
    expect(card).toHaveTextContent("Restart-Service Spooler");
    expect(card).toHaveTextContent("Asked by rdmcp-agent");
    expect(card).toHaveTextContent("3 devices");
    expect(await screen.findByLabelText("1 approval waiting")).toBeInTheDocument();
    await user.type(within(card).getByLabelText("Reason"), "ticket 42");
    await user.click(within(card).getByRole("button", { name: "Approve" }));
    expect(await screen.findByText("Nothing waiting for a decision")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByLabelText("1 approval waiting")).not.toBeInTheDocument());
    await user.click(screen.getByRole("tab", { name: "All" }));
    const all = await screen.findAllByTestId("approval");
    expect(all[0]).toHaveTextContent("Approved by admin: ticket 42");
    // RdMCP's summary is split: the command in its own block, the device names beside the ids.
    const rd = all.find((c) => c.textContent?.includes("winget upgrade --all"))!;
    expect(rd).not.toHaveTextContent("An AI agent asks");
    expect(within(rd).getByText("winget upgrade --all").tagName).toBe("PRE");
    expect(rd).toHaveTextContent("office-pc");
  });

  it("closes an open access window before the next timer tick", async ({ onTestFinished }) => {
    const clock = vi.spyOn(hooks, "useNow").mockReturnValue(Date.now());
    onTestFinished(() => { clock.mockRestore(); });
    const user = userEvent.setup();
    renderApp("/approvals");
    // The pending queue may be empty after the previous test: switch to All first.
    await user.click(await screen.findByRole("tab", { name: "All" }, { timeout: 5000 }));
    const card = (await screen.findAllByTestId("approval")).find((c) => c.textContent?.includes("read window on 2 devices"))!;
    expect(card).toHaveTextContent("Window open, ends");
    await user.click(within(card).getByRole("button", { name: "Close window" }));
    await waitFor(() => expect(within(card).queryByRole("button", { name: "Close window" })).not.toBeInTheDocument());
    expect(card).toBeInTheDocument();
    expect(card).not.toHaveTextContent("Window open, ends");
  });

  it("lists the agent journal on the audit page", async () => {
    renderApp("/audit?tab=agents");
    expect(await screen.findByText("blocked by policy: rm", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getAllByText("rdmcp-agent").length).toBeGreaterThan(0);
  });
});

describe("personal address book sharing", () => {
  beforeEach(() => loginAs(1));

  it("shares a personal book by tag, read-only, after confirming", async () => {
    const user = userEvent.setup();
    renderApp("/my/address-books?book=1");
    await user.click(await screen.findByRole("button", { name: /^Share/ }, { timeout: 5000 }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Read-only")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("combobox", { name: "What to share" }));
    await user.click(await screen.findByRole("option", { name: "Only tag work" }));
    await user.click(within(dialog).getAllByRole("combobox")[0]!);
    await user.click(await screen.findByRole("option", { name: /Maria Kuznetsova/ }));
    const confirm = within(dialog).getByRole("button", { name: "Confirm and share" });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText("Your password"), "wrong");
    await user.click(confirm);
    expect(await screen.findByText("The password, code or passkey did not match")).toBeInTheDocument();
    await user.clear(within(dialog).getByLabelText("Your password"));
    await user.type(within(dialog).getByLabelText("Your password"), "admin");
    await user.click(confirm);
    const row = await within(dialog).findByText("maria");
    expect(row.closest("li")).toHaveTextContent("work");
    expect(row.closest("li")).toHaveTextContent("Read-only");
  });
});

describe("profile → connect an AI agent", () => {
  it("generates a token in place and keeps it out of the env commands", async () => {
    const user = userEvent.setup();
    renderApp("/my/profile");
    await user.click(await screen.findByRole("tab", { name: "API & MCP" }, { timeout: 5000 }));
    const gen = await screen.findByRole("button", { name: "Generate token" }, { timeout: 5000 });
    const days = screen.getByLabelText("Expires", { selector: "#mcp-token-expiry" });
    await user.clear(days);
    await user.type(days, "7");
    await user.click(gen);
    const box = await screen.findByTestId("mcp-token-created");
    const token = within(box).getByText(/^rdp_[A-Za-z0-9]{40}$/).textContent!;
    // The setup commands carry the token; the commands for the agent do not.
    expect(within(screen.getByTestId("mcp-env-setup")).getAllByText(new RegExp(token)).length).toBeGreaterThan(0);
    const agentCmd = screen.getByText(/^claude mcp add-json rdpanel/);
    expect(agentCmd).toHaveTextContent("Bearer ${RDPANEL_TOKEN}");
    expect(agentCmd).not.toHaveTextContent(token);
    await user.click(screen.getByRole("tab", { name: "In the command" }));
    expect(screen.getByText(/^claude mcp add --transport http rdpanel/)).toHaveTextContent(`Bearer ${token}`);
  });
});

describe("first sign-in tour", () => {
  it("opens once for a new admin and can be replayed from the user menu", async () => {
    loginAs(1, { tour: true });
    const user = userEvent.setup();
    renderApp("/");
    const dialog = await screen.findByRole("dialog", undefined, { timeout: 5000 });
    expect(within(dialog).getByText("Step 1 of 6")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Next/ }));
    expect(within(dialog).getByText("Install the client")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Back/ }));
    await user.click(within(dialog).getByRole("button", { name: "Skip" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(localStorage.getItem("rdpanel-onboarding-seen:1")).toBe("1");

    await user.click(screen.getByRole("button", { name: "Account menu" }));
    await user.click(await screen.findByRole("menuitem", { name: "Panel tour" }));
    expect(await screen.findByText("Step 1 of 6")).toBeInTheDocument();
  });
});
