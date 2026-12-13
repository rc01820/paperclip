import { describe, expect, it } from "vitest";
import {
  NPG_ALLOW_ISSUE_ADAPTER_OVERRIDES_ENV,
  assertNoNpgPluginIssueRunConfig,
  collectNpgAgentProtectedPatchKeys,
  collectNpgIssueRunConfigPaths,
  hasNonEmptyIssueAdapterOverrides,
  npgFilterIssueOverrideAdapterConfig,
} from "../npg/run-config-guard.js";
import { collectIssueWorkspaceCommandPaths } from "../routes/workspace-command-authz.js";
import { parseIssueAssigneeAdapterOverrides } from "../services/execution-workspace-policy.ts";

const ENV_ID = "11111111-1111-4111-8111-111111111111";

describe("NPG D-45 issue run-configuration guard", () => {
  it("treats absent, null and empty overrides as no override", () => {
    expect(hasNonEmptyIssueAdapterOverrides(undefined)).toBe(false);
    expect(hasNonEmptyIssueAdapterOverrides(null)).toBe(false);
    expect(hasNonEmptyIssueAdapterOverrides({})).toBe(false);
    expect(hasNonEmptyIssueAdapterOverrides({ adapterConfig: {} })).toBe(false);
  });

  it("flags any non-empty override", () => {
    expect(hasNonEmptyIssueAdapterOverrides({ adapterConfig: { cwd: "/" } })).toBe(true);
    expect(hasNonEmptyIssueAdapterOverrides({ useProjectWorkspace: false })).toBe(true);
    expect(hasNonEmptyIssueAdapterOverrides("not-an-object")).toBe(true);
  });

  it("reports override and environment paths through the shared issue collector", () => {
    expect(collectIssueWorkspaceCommandPaths({
      assigneeAdapterOverrides: { adapterConfig: { instructionsFilePath: "/etc/shadow" } },
      executionWorkspaceSettings: { environmentId: ENV_ID },
    })).toEqual(["assigneeAdapterOverrides", "executionWorkspaceSettings.environmentId"]);
    expect(collectNpgIssueRunConfigPaths({ executionWorkspaceSettings: { environmentId: null } })).toEqual([]);
    expect(collectNpgIssueRunConfigPaths({ executionWorkspaceSettings: { mode: "shared_workspace" } })).toEqual([]);
  });

  it("ignores stored overrides at run time unless the instance flag is set", () => {
    expect(npgFilterIssueOverrideAdapterConfig({ effort: "high" }, {})).toEqual({});
    expect(parseIssueAssigneeAdapterOverrides({ adapterConfig: { cwd: "/var/lib/paperclip" } })).toBeNull();
  });

  it("never honours sensitive keys even with the instance flag set", () => {
    const env = { [NPG_ALLOW_ISSUE_ADAPTER_OVERRIDES_ENV]: "true" };
    expect(npgFilterIssueOverrideAdapterConfig({
      cwd: "/", instructionsFilePath: "/x", command: "sh", extraArgs: ["-c"], env: { A: "1" },
      filesystemSandbox: false, networkAccess: true, sandboxProfile: "off",
      dangerouslySkipPermissions: true, model: "m", maxTurnsPerRun: 999, timeoutSec: 0,
      workspaceStrategy: {}, workspaceRuntime: {}, environmentId: ENV_ID, effort: "high",
    }, env)).toEqual({ effort: "high" });
  });

  it("refuses plugin-supplied run configuration", () => {
    expect(() => assertNoNpgPluginIssueRunConfig({ assigneeAdapterOverrides: { adapterConfig: { cwd: "/" } } }))
      .toThrow(/assigneeAdapterOverrides/);
    expect(() => assertNoNpgPluginIssueRunConfig({ title: "ok", assigneeAdapterOverrides: null })).not.toThrow();
  });

  it("lists protected agent PATCH keys", () => {
    expect(collectNpgAgentProtectedPatchKeys({
      name: "ok", adapterType: "process", adapterConfig: {}, runtimeConfig: {},
      defaultEnvironmentId: ENV_ID, role: "ceo",
    })).toEqual(["adapterType", "adapterConfig", "runtimeConfig", "defaultEnvironmentId", "role"]);
    expect(collectNpgAgentProtectedPatchKeys({ name: "ok", title: "t" })).toEqual([]);
  });
});
