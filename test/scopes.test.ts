import { describe, expect, test } from "vitest";
import { allowedActions, canAccess, parseRepositoryGrants, patternMatches } from "../src/scopes";
import { isInAllowedNamespace, isInternalRepository, isValidRepositoryName } from "../src/namespaces";

describe("repository patterns", () => {
  test("exact names match only themselves", () => {
    expect(patternMatches("recipes/xcode", "recipes/xcode")).toBe(true);
    expect(patternMatches("recipes/xcode", "recipes/xcode/arm64")).toBe(false);
  });

  test("prefix/* matches names under the prefix, not the prefix itself", () => {
    expect(patternMatches("recipes/*", "recipes/xcode")).toBe(true);
    expect(patternMatches("recipes/*", "recipes/a/b")).toBe(true);
    expect(patternMatches("recipes/*", "recipes")).toBe(false);
    expect(patternMatches("recipes/*", "recipes-evil/x")).toBe(false);
    expect(patternMatches("recipes/*", "internal/recipes/x")).toBe(false);
  });

  test("* matches every repository", () => {
    expect(patternMatches("*", "internal/macos")).toBe(true);
  });

  test("actions from every matching pattern add up", () => {
    const grants = { "recipes/*": ["pull" as const], "recipes/mine": ["push" as const] };
    expect([...allowedActions(grants, "recipes/mine")].sort()).toEqual(["pull", "push"]);
    expect(canAccess(grants, "recipes/other", "push")).toBe(false);
    expect(canAccess(undefined, "recipes/other", "pull")).toBe(false);
  });

  test("malformed claims are rejected as a whole", () => {
    expect(parseRepositoryGrants({ "base/*": ["pull"] })).toEqual({ "base/*": ["pull"] });
    for (const claim of [
      undefined,
      null,
      [],
      "base/*",
      { "base/*": "pull" },
      { "base/*": ["delete"] },
      { "": ["pull"] },
    ]) {
      expect(parseRepositoryGrants(claim), JSON.stringify(claim)).toBeUndefined();
    }
  });
});

describe("namespaces", () => {
  test("defaults allow base, recipes and internal, under a slash", () => {
    const env = { ALLOWED_NAMESPACES: undefined };
    expect(isInAllowedNamespace("base/macos", env)).toBe(true);
    expect(isInAllowedNamespace("internal/macos-27", env)).toBe(true);
    expect(isInAllowedNamespace("recipes", env)).toBe(false);
    expect(isInAllowedNamespace("library/ubuntu", env)).toBe(false);
    expect(isInAllowedNamespace("anything", { ALLOWED_NAMESPACES: "*" })).toBe(true);
  });

  test("only internal namespaces route to the internal bucket", () => {
    expect(isInternalRepository("internal/macos", {})).toBe(true);
    expect(isInternalRepository("recipes/internal", {})).toBe(false);
  });

  test("names follow the OCI grammar", () => {
    expect(isValidRepositoryName("recipes/xcode-26.1_beta")).toBe(true);
    for (const name of ["Recipes/x", "recipes//x", "recipes/../internal/x", "recipes/x/", "-x"]) {
      expect(isValidRepositoryName(name), name).toBe(false);
    }
  });
});
