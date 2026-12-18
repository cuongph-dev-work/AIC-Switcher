import { describe, expect, it } from "vitest";
import { MESSAGES } from "./messages";
import {
  validateAccountName,
  validateFailoverPct,
  validatePoolEnable,
  validateProxyKeyName,
  validateProxyMaxBodyMb,
  validateProxyPort,
  validateWeeklyThreshold,
} from "./validation";

describe("frontend input validation", () => {
  it("validates account name length 1..64 and rejects control chars", () => {
    expect(validateAccountName("  Work Slot  ")).toEqual({ ok: true, value: "Work Slot" });
    expect(validateAccountName("A".repeat(64))).toEqual({ ok: true, value: "A".repeat(64) });
    const emoji64 = "Ab1!Ａ１あア漢😀" + "a".repeat(54);
    expect([...emoji64].length).toBe(64);
    expect(emoji64.length).toBe(65);
    expect(validateAccountName(emoji64)).toEqual({ ok: true, value: emoji64 });
    expect(validateAccountName(emoji64 + "z")).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("")).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("   ")).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("A".repeat(65))).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("bad\nname")).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("bad\rname")).toEqual({ ok: false, message: MESSAGES.MSG01 });
    expect(validateAccountName("bad\0name")).toEqual({ ok: false, message: MESSAGES.MSG01 });
  });

  it("validates weekly lock threshold integer 1..99", () => {
    expect(validateWeeklyThreshold(1)).toEqual({ ok: true, value: 1 });
    expect(validateWeeklyThreshold("99")).toEqual({ ok: true, value: 99 });
    expect(validateWeeklyThreshold(0)).toEqual({ ok: false, message: MESSAGES.MSG02 });
    expect(validateWeeklyThreshold(100)).toEqual({ ok: false, message: MESSAGES.MSG02 });
    expect(validateWeeklyThreshold("1.5")).toEqual({ ok: false, message: MESSAGES.MSG02 });
    expect(validateWeeklyThreshold("")).toEqual({ ok: false, message: MESSAGES.MSG02 });
  });

  it("validates failover threshold set {10, 5, 0}", () => {
    expect(validateFailoverPct(10)).toEqual({ ok: true, value: 10 });
    expect(validateFailoverPct(5)).toEqual({ ok: true, value: 5 });
    expect(validateFailoverPct(0)).toEqual({ ok: true, value: 0 });
    expect(validateFailoverPct(15)).toEqual({ ok: false, message: MESSAGES.MSG03 });
  });

  it("blocks enabling pool when needs-login or weeklyLock locked", () => {
    expect(
      validatePoolEnable({
        state: "needs-login",
        weeklyLock: null,
      }),
    ).toEqual({ ok: false, message: MESSAGES.MSG04 });
    expect(
      validatePoolEnable({
        state: "idle",
        weeklyLock: { enabled: true, remainingThreshold: 20, locked: true },
      }),
    ).toEqual({ ok: false, message: MESSAGES.MSG04 });
    expect(
      validatePoolEnable({
        state: "idle",
        weeklyLock: { enabled: true, remainingThreshold: 20, locked: false },
      }),
    ).toEqual({ ok: true });
  });

  it("validates proxy port integer 1024..65535", () => {
    expect(validateProxyPort(1024)).toEqual({ ok: true, value: 1024 });
    expect(validateProxyPort("65535")).toEqual({ ok: true, value: 65535 });
    expect(validateProxyPort(1023)).toEqual({ ok: false, message: MESSAGES.MSG14 });
    expect(validateProxyPort(65536)).toEqual({ ok: false, message: MESSAGES.MSG14 });
    expect(validateProxyPort("8783.5")).toEqual({ ok: false, message: MESSAGES.MSG14 });
  });

  it("validates proxy max body MB integer 2..256", () => {
    expect(validateProxyMaxBodyMb(2)).toEqual({ ok: true, value: 2 });
    expect(validateProxyMaxBodyMb("256")).toEqual({ ok: true, value: 256 });
    expect(validateProxyMaxBodyMb(1)).toEqual({ ok: false, message: MESSAGES.MSG29 });
    expect(validateProxyMaxBodyMb(257)).toEqual({ ok: false, message: MESSAGES.MSG29 });
    expect(validateProxyMaxBodyMb(64.5)).toEqual({ ok: false, message: MESSAGES.MSG29 });
  });

  it("validates proxy API key names (1..64 Unicode scalars, control chars rejected before trim)", () => {
    expect(validateProxyKeyName("  MacBook LAN  ")).toEqual({
      ok: true,
      value: "MacBook LAN",
    });
    const emoji64 = "K1🔑" + "x".repeat(61);
    expect([...emoji64].length).toBe(64);
    expect(validateProxyKeyName(emoji64)).toEqual({ ok: true, value: emoji64 });
    expect(validateProxyKeyName(emoji64 + "y")).toEqual({
      ok: false,
      message: MESSAGES.MSG33,
    });
    expect(validateProxyKeyName("")).toEqual({ ok: false, message: MESSAGES.MSG33 });
    expect(validateProxyKeyName("   ")).toEqual({ ok: false, message: MESSAGES.MSG33 });
    expect(validateProxyKeyName("bad\nkey")).toEqual({
      ok: false,
      message: MESSAGES.MSG33,
    });
    expect(validateProxyKeyName("bad\rkey")).toEqual({
      ok: false,
      message: MESSAGES.MSG33,
    });
    expect(validateProxyKeyName("bad\0key")).toEqual({
      ok: false,
      message: MESSAGES.MSG33,
    });
    expect(validateProxyKeyName("bad\tkey")).toEqual({
      ok: false,
      message: MESSAGES.MSG33,
    });
  });
});
