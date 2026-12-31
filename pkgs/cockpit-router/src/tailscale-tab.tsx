// Network → Tailscale: router.tailscale settings, and the node's live state.
//
// The auth key itself never enters the settings JSON: the form stores a path,
// and "Set auth key" writes the key to that root-owned file (TokenFileField).
// The router reads it only to log in, so a new key takes effect at the next
// login: "Log in again" restarts the unit that does it.
import { useCallback, useEffect, useState } from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Form,
  FormGroup,
  FormSection,
  HelperText,
  HelperTextItem,
  Label,
  Split,
  SplitItem,
  Stack,
  StackItem,
  Switch,
  TextInput,
} from "@patternfly/react-core";
import { Table, Thead, Tbody, Tr, Th, Td } from "@patternfly/react-table";
import { ListEditor, hint } from "./settings";
import type { Settings } from "./settings";
import { errMsg, getPath } from "./nix";
import { TokenFileField } from "./ingress-widgets";
import type { SecretWording } from "./ingress-widgets";
import { DEFAULT_AUTH_KEY_FILE, TAILSCALE_UNIT, parseStatus, pendingRoutes } from "./tailscale";
import type {
  TailscaleError,
  TailscaleField,
  TailscalePeer,
  TailscaleState,
  TailscaleStatus,
} from "./tailscale";
import type { TailscaleSettings, TailscaleStatusJson } from "./types";

const _ = cockpit.gettext;

const REFRESH_MS = 5000;

const AUTH_KEY: SecretWording = {
  title: _("Set auth key"),
  secret: _("Auth key"),
  pathHint: _("Path to a root-owned file on the router — never the key itself."),
  open: _("Set auth key…"),
  save: _("Save key"),
  saved: _("Key saved to $0. If the router is already waiting for it, choose Log in again below."),
};

// The section as the form holds it, read leaf by leaf so a partly filled
// section does not hide the defaults of the rest.
export const tailscaleSettings = (s: Settings): TailscaleSettings => ({
  enable: Boolean(s.valueOf("tailscale.enable", false)),
  loginServer: s.valueOf<string | null>("tailscale.loginServer", null),
  authKeyFile: s.valueOf<string | null>("tailscale.authKeyFile", null),
  hostname: s.valueOf<string | null>("tailscale.hostname", null),
  tags: s.valueOf<string[]>("tailscale.tags", []),
  advertiseRoutes: s.valueOf<string[]>("tailscale.advertiseRoutes", []),
  advertiseExitNode: Boolean(s.valueOf("tailscale.advertiseExitNode", false)),
  acceptRoutes: Boolean(s.valueOf("tailscale.acceptRoutes", false)),
});

// ── Status ──────────────────────────────────────────────────────────────────
const loadStatus = (): Promise<TailscaleStatus> =>
  cockpit
    .spawn(["tailscale", "status", "--json"], { superuser: "try", err: "message" })
    .then((out: string) => parseStatus(JSON.parse(out) as TailscaleStatusJson));

// What the login unit last reported, "" when it said nothing.
const loadLoginReport = (): Promise<string> =>
  cockpit
    .spawn(["systemctl", "show", "-P", "StatusText", "--", TAILSCALE_UNIT], { err: "ignore" })
    .then((out: string) => out.trim())
    .catch(() => "");

const StateLabel = ({ state }: { state: TailscaleState }) => {
  switch (state) {
    case "connected": {
      return <Label color="green">{_("Connected")}</Label>;
    }
    case "connecting": {
      return <Label color="blue">{_("Connecting…")}</Label>;
    }
    case "needsLogin": {
      return <Label color="red">{_("Not logged in")}</Label>;
    }
    case "needsApproval": {
      return <Label color="orange">{_("Waiting for approval on the control server")}</Label>;
    }
    case "stopped": {
      return <Label color="grey">{_("Stopped")}</Label>;
    }
    default: {
      return <Label color="grey">{_("Unknown")}</Label>;
    }
  }
};

const pathText = (p: TailscalePeer) =>
  p.path === "direct"
    ? cockpit.format(_("direct, $0"), p.via)
    : p.path === "relayed"
      ? cockpit.format(_("relayed through $0"), p.via)
      : "—";

const Peers = ({ peers }: { peers: TailscalePeer[] }) =>
  peers.length === 0 ? (
    <>{_("No other devices in the tailnet yet.")}</>
  ) : (
    <Table variant="compact" aria-label={_("Tailnet devices")}>
      <Thead>
        <Tr>
          <Th>{_("Device")}</Th>
          <Th>{_("Address")}</Th>
          <Th>{_("Status")}</Th>
          <Th>{_("Connection")}</Th>
          <Th>{_("Subnets")}</Th>
        </Tr>
      </Thead>
      <Tbody>
        {peers.map((p) => (
          <Tr key={p.id}>
            <Td>
              {p.name}
              {p.os && <small>{` (${p.os})`}</small>}
            </Td>
            <Td>{p.ips.join(", ") || "—"}</Td>
            <Td>
              <Label color={p.online ? "green" : "grey"} isCompact>
                {p.online ? _("online") : _("offline")}
              </Label>
            </Td>
            <Td>{pathText(p)}</Td>
            <Td>{p.routes.join(", ") || "—"}</Td>
          </Tr>
        ))}
      </Tbody>
    </Table>
  );

const StatusCard = ({ applied }: { applied: TailscaleSettings }) => {
  const enabled = Boolean(applied.enable);
  const [status, setStatus] = useState<TailscaleStatus | null>(null);
  const [report, setReport] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loginError, setLoginError] = useState("");

  const reload = useCallback(() => {
    void loadLoginReport().then(setReport);
    loadStatus()
      .then((st) => {
        setStatus(st);
        setError("");
      })
      .catch((e: unknown) => {
        setStatus(null);
        setError(errMsg(e));
      });
  }, []);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    reload();
    const timer = window.setInterval(() => {
      if (!cockpit.hidden) {
        reload();
      }
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [enabled, reload]);

  const logIn = () => {
    setBusy(true);
    setLoginError("");
    cockpit
      .spawn(["systemctl", "restart", "--", TAILSCALE_UNIT], {
        superuser: "require",
        err: "message",
      })
      .catch((e: unknown) => setLoginError(errMsg(e)))
      .finally(() => {
        setBusy(false);
        reload();
      });
  };

  const connected = status?.state === "connected";
  const pending = status && connected ? pendingRoutes(status, applied) : [];

  return (
    <Card isCompact>
      <CardTitle>
        <Split hasGutter>
          <SplitItem isFilled>{_("Tailnet status")}</SplitItem>
          {enabled && !connected && (
            <SplitItem>
              <Button variant="secondary" onClick={logIn} isDisabled={busy} isLoading={busy}>
                {_("Log in again")}
              </Button>
            </SplitItem>
          )}
        </Split>
      </CardTitle>
      <CardBody>
        <Stack hasGutter>
          {!enabled && (
            <StackItem>
              <Alert
                variant="info"
                isInline
                isPlain
                title={_("Tailscale is not running — enable it and apply the configuration.")}
              />
            </StackItem>
          )}
          {loginError && (
            <StackItem>
              <Alert variant="danger" isInline isPlain title={_("Could not start the login")}>
                {loginError}
              </Alert>
            </StackItem>
          )}
          {enabled && error && (
            <StackItem>
              <Alert variant="danger" isInline isPlain title={_("Could not read the status")}>
                {error}
              </Alert>
            </StackItem>
          )}
          {enabled && status && (
            <>
              {status.health.map((h) => (
                <StackItem key={h}>
                  <Alert variant="warning" isInline isPlain title={h} />
                </StackItem>
              ))}
              {pending.length > 0 && (
                <StackItem>
                  <Alert
                    variant="warning"
                    isInline
                    isPlain
                    title={cockpit.format(
                      _("Advertised, but not approved on the control server: $0"),
                      pending.join(", "),
                    )}
                  />
                </StackItem>
              )}
              <StackItem>
                <DescriptionList isHorizontal isCompact>
                  <DescriptionListGroup>
                    <DescriptionListTerm>{_("State")}</DescriptionListTerm>
                    <DescriptionListDescription>
                      <StateLabel state={status.state} />
                      {!connected && report && (
                        <div>
                          <small>{report}</small>
                        </div>
                      )}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                  <DescriptionListGroup>
                    <DescriptionListTerm>{_("Name")}</DescriptionListTerm>
                    <DescriptionListDescription>{status.name || "—"}</DescriptionListDescription>
                  </DescriptionListGroup>
                  <DescriptionListGroup>
                    <DescriptionListTerm>{_("Addresses")}</DescriptionListTerm>
                    <DescriptionListDescription>
                      {status.ips.join(", ") || "—"}
                    </DescriptionListDescription>
                  </DescriptionListGroup>
                </DescriptionList>
              </StackItem>
              {connected && (
                <StackItem>
                  <Peers peers={status.peers} />
                </StackItem>
              )}
            </>
          )}
        </Stack>
      </CardBody>
    </Card>
  );
};

// ── Tab ─────────────────────────────────────────────────────────────────────
export const TailscaleTab = ({ s, errors }: { s: Settings; errors: TailscaleError[] }) => {
  const t = tailscaleSettings(s);
  const enabled = Boolean(t.enable);
  const applied = (getPath(s.effective, "tailscale") ?? {}) as TailscaleSettings;
  const lan = `${s.valueOf("lan.networkAddress", "192.168.1.0")}/${s.valueOf("lan.prefixLength", 24)}`;

  const errorsOf = (field: TailscaleField) => errors.filter((e) => e.field === field);
  const invalid = (field: TailscaleField) => (errorsOf(field).length > 0 ? "error" : "default");
  const fieldErrors = (field: TailscaleField) => {
    const list = errorsOf(field);
    return list.length > 0 ? (
      <HelperText>
        {list.map((e) => (
          <HelperTextItem key={e.message} variant="error">
            {e.message}
          </HelperTextItem>
        ))}
      </HelperText>
    ) : null;
  };

  return (
    <Stack hasGutter>
      <StackItem>
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          <FormGroup
            label={_("Enable Tailscale")}
            fieldId="tsEnable"
            labelHelp={hint(
              _(
                "Joins the router to a Tailscale or Headscale network. Its devices are trusted like the LAN: they can reach the LAN subnets you advertise, and Cockpit, SSH and DNS on the router.",
              ),
            )}
          >
            <Switch
              id="tsEnable"
              isChecked={enabled}
              isDisabled={s.lockedOf("tailscale.enable")}
              onChange={(_e, c) => s.setLeaf("tailscale.enable", c)}
              aria-label={_("Enable Tailscale")}
            />
          </FormGroup>
          <FormGroup
            label={_("Login server")}
            fieldId="tsServer"
            labelHelp={hint(
              _("The address of your Headscale server. Leave empty for Tailscale's own service."),
            )}
          >
            <TextInput
              id="tsServer"
              value={t.loginServer ?? ""}
              placeholder="https://headscale.example.com"
              isDisabled={s.lockedOf("tailscale.loginServer")}
              validated={invalid("loginServer")}
              onChange={(_e, v) => s.setLeaf("tailscale.loginServer", v.trim() || null)}
            />
            {fieldErrors("loginServer")}
          </FormGroup>
          <TokenFileField
            s={s}
            leaf="tailscale.authKeyFile"
            fieldId="tsKeyFile"
            defaultFile={DEFAULT_AUTH_KEY_FILE}
            label={_("Auth key file")}
            wording={AUTH_KEY}
            isRequired={enabled}
            scopes={_(
              "Create a pre-auth key on the control server: in the Tailscale admin console under Settings → Keys, or with headscale preauthkeys create.",
            )}
            helper={errorsOf("authKeyFile")
              .map((e) => e.message)
              .join(" ")}
          />
          <FormGroup
            label={_("Name in the tailnet")}
            fieldId="tsName"
            labelHelp={hint(_("Leave empty to use the router's host name."))}
          >
            <TextInput
              id="tsName"
              value={t.hostname ?? ""}
              placeholder={s.valueOf("hostName", "router")}
              isDisabled={s.lockedOf("tailscale.hostname")}
              validated={invalid("hostname")}
              onChange={(_e, v) => s.setLeaf("tailscale.hostname", v.trim() || null)}
            />
            {fieldErrors("hostname")}
          </FormGroup>
          <FormGroup
            label={_("Tags")}
            fieldId="tsTags"
            labelHelp={hint(
              _(
                "Tags to ask for at login. The control server's policy must allow them. Changing them, or the login server, logs the router in again and needs a valid auth key.",
              ),
            )}
          >
            <ListEditor
              value={t.tags ?? []}
              placeholder="tag:subnet-router"
              isDisabled={s.lockedOf("tailscale.tags")}
              onChange={(v) => s.setLeaf("tailscale.tags", v)}
            />
            {fieldErrors("tags")}
          </FormGroup>
          <FormSection title={_("Routing")} titleElement="h2">
            <FormGroup
              label={_("Advertised routes")}
              fieldId="tsRoutes"
              labelHelp={hint(
                _(
                  "Subnets the tailnet reaches through the router, usually the LAN. Approve each one on the control server.",
                ),
              )}
            >
              <ListEditor
                value={t.advertiseRoutes ?? []}
                placeholder={lan}
                isDisabled={s.lockedOf("tailscale.advertiseRoutes")}
                onChange={(v) => s.setLeaf("tailscale.advertiseRoutes", v)}
              />
              {fieldErrors("advertiseRoutes")}
            </FormGroup>
            <FormGroup
              label={_("Offer as exit node")}
              fieldId="tsExit"
              labelHelp={hint(
                _(
                  "Lets tailnet devices send all their internet traffic through this router. Approve it on the control server too.",
                ),
              )}
            >
              <Switch
                id="tsExit"
                isChecked={Boolean(t.advertiseExitNode)}
                isDisabled={s.lockedOf("tailscale.advertiseExitNode")}
                onChange={(_e, c) => s.setLeaf("tailscale.advertiseExitNode", c)}
                aria-label={_("Offer as exit node")}
              />
            </FormGroup>
            <FormGroup
              label={_("Accept routes")}
              fieldId="tsAccept"
              labelHelp={hint(
                _(
                  "Lets the router and the LAN reach subnets other devices advertise. A subnet that overlaps one of the router's own networks takes over its traffic.",
                ),
              )}
            >
              <Switch
                id="tsAccept"
                isChecked={Boolean(t.acceptRoutes)}
                isDisabled={s.lockedOf("tailscale.acceptRoutes")}
                onChange={(_e, c) => s.setLeaf("tailscale.acceptRoutes", c)}
                aria-label={_("Accept routes")}
              />
            </FormGroup>
          </FormSection>
        </Form>
      </StackItem>
      <StackItem>
        <StatusCard applied={applied} />
      </StackItem>
    </Stack>
  );
};
