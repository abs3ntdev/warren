import { test, expect } from "./fixtures";

test("unused rules: retention note, one-click remove, bulk remove with confirm", async ({
  page,
  apiCalls,
}) => {
  await page.goto("/rewrites");
  const sec = page.getByTestId("stale-rules");
  await expect(
    sec.getByRole("heading", { name: "Unused rules" }),
  ).toBeVisible();
  await expect(sec.getByTestId("stale-retention")).toContainText(
    "retention 90 days",
  );
  await expect(sec.getByTestId("stale-retention")).toContainText(
    "never within that history",
  );
  await expect(sec.getByTestId("stale-short-history")).toBeVisible();
  const row = (name: string) =>
    sec.getByTestId("stale-row").filter({ hasText: name });
  // Stale (last hit 45d ago) vs never matched within retention; active rules are hidden.
  await expect(row("nas.lan")).toContainText("no hits in 30d");
  await expect(row("nas.lan")).toContainText("45d ago");
  await expect(row("vpn.home.example.com")).toContainText(
    "never matched within retention",
  );
  await expect(row("clients4.google.com")).toContainText("lan");
  await expect(row("corp.example")).toContainText("forwarder");
  await expect(row("grafana.lan")).toHaveCount(0);
  await expect(sec.getByText("never matched", { exact: true })).toHaveCount(0);

  // Show active: grafana.lan appears with hits, without a remove button.
  await sec.getByLabel("show active").check();
  await expect(row("grafana.lan")).toContainText("active");
  await expect(
    row("grafana.lan").getByRole("button", { name: "remove" }),
  ).toHaveCount(0);
  await sec.getByLabel("show active").uncheck();

  // One-click remove.
  await row("nas.lan").getByRole("button", { name: "remove" }).click();
  await expect(row("nas.lan")).toHaveCount(0);
  const one = apiCalls.find(
    (c) => c.method === "POST" && c.path === "/rules/stale/remove",
  );
  expect(one?.body).toMatchObject({
    rules: [{ kind: "rewrite", name: "nas.lan" }],
  });
  expect((one?.body as { hash: string }).hash).toBeTruthy();

  // Bulk: select two, confirm dialog lists them, cancel keeps them, confirm removes.
  await sec.getByLabel("select vpn.home.example.com").check();
  await sec.getByLabel("select clients4.google.com").check();
  await sec.getByRole("button", { name: "Remove 2 selected…" }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByTestId("stale-confirm-list")).toContainText(
    "vpn.home.example.com",
  );
  await expect(dlg.getByTestId("stale-confirm-list")).toContainText(
    "clients4.google.com",
  );
  await dlg.getByRole("button", { name: "Cancel" }).click();
  await expect(row("vpn.home.example.com")).toHaveCount(1);
  await sec.getByRole("button", { name: "Remove 2 selected…" }).click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Remove 2" })
    .click();
  await expect(row("vpn.home.example.com")).toHaveCount(0);
  await expect(row("clients4.google.com")).toHaveCount(0);
  const bulk = apiCalls
    .filter((c) => c.method === "POST" && c.path === "/rules/stale/remove")
    .at(-1);
  expect((bulk?.body as { rules: unknown[] }).rules).toEqual(
    expect.arrayContaining([
      { kind: "rewrite", name: "vpn.home.example.com" },
      { kind: "allow", name: "clients4.google.com", group: "lan" },
    ]),
  );
  expect((bulk?.body as { rules: unknown[] }).rules).toHaveLength(2);
  // The rewrites table above reloads too.
  await expect(page.locator("table").first()).not.toContainText(
    "vpn.home.example.com",
  );
});

test("unused rules: select all and window change", async ({
  page,
  apiCalls,
}) => {
  await page.goto("/rewrites");
  const sec = page.getByTestId("stale-rules");
  await expect(sec.getByTestId("stale-row").first()).toBeVisible();
  await sec.getByLabel("window in days").selectOption("60");
  await expect(
    sec.getByTestId("stale-row").filter({ hasText: "nas.lan" }),
  ).toHaveCount(1);
  expect(apiCalls.some((c) => c.path === "/rules/stale?days=60")).toBe(true);
  await sec.getByLabel("select all unused").check();
  // Rows can still settle after the window change: compare the label with the live count.
  const btn = sec.getByRole("button", { name: /^Remove \d+ selected…$/ });
  await expect(btn).toBeVisible();
  await expect
    .poll(async () => (await btn.textContent())?.match(/\d+/)?.[0] === String(await sec.getByTestId("stale-row").count()))
    .toBe(true);
});

test("unused rules: explains when no query log is configured", async ({
  page,
  apiCalls: _,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem("warren.mock.querylog", "0"),
  );
  await page.goto("/rewrites");
  await expect(page.getByTestId("stale-unavailable")).toContainText(
    "query-log",
  );
});
