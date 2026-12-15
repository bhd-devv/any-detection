"use client";

import type { BehaviorProbeData } from "@/modules/automation/types";

interface PointerPoint {
  x: number;
  y: number;
  t: number;
}

const MAX_POINTS = 500;
const MAX_KEY_TIMESTAMPS = 100;
const AUTOMATION_STACK_REGEX =
  /pptr:|UtilityScript\.|newHandler\.<computed>|chrome:\/\/remote\/|chrome:\/\/marionette\/|resource:\/\/gre\/modules\/marionette|juggler/i;

export function inspectStackForLeaks(stack: string | undefined): {
  automationFrames: string[];
  bareFiles: string[];
} {
  if (!stack) {
    return { automationFrames: [], bareFiles: [] };
  }

  const automationFrames = new Set<string>();
  const bareFiles = new Set<string>();

  for (const line of String(stack).split("\n")) {
    if (AUTOMATION_STACK_REGEX.test(line)) {
      automationFrames.add(line.trim().slice(0, 160));
    }
    if (!/^\s*at /.test(line)) {
      continue;
    }
    for (const match of line.matchAll(/([^\s(),]*):(\d+):(\d+)/g)) {
      const file = match[1] ?? "";
      if (
        !file ||
        file === "<anonymous>" ||
        file.startsWith("/") ||
        /^[a-z][a-z0-9+.-]*:/i.test(file)
      ) {
        continue;
      }
      bareFiles.add(file);
    }
  }

  return {
    automationFrames: Array.from(automationFrames),
    bareFiles: automationFrames.size > 0 ? [] : Array.from(bareFiles),
  };
}

export function isCoordinateLeak(
  e: {
    pageX?: number;
    pageY?: number;
    screenX?: number;
    screenY?: number;
    clientX?: number;
    clientY?: number;
  },
  isTouch: boolean,
): boolean {
  if (typeof window === "undefined" || isTouch) return false;
  // Вікно на моніторі з від'ємними координатами (другий екран ліворуч або
  // зверху) може дати випадковий збіг client/screen — не судимо.
  if (
    typeof window.screenX === "number" &&
    typeof window.screenY === "number" &&
    (window.screenX < 0 || window.screenY < 0)
  ) {
    return false;
  }
  if (window.outerHeight - window.innerHeight <= 1) {
    // Fullscreen mode legitimately aligns viewport and screen coordinates
    return false;
  }

  const { screenX, screenY, clientX, clientY } = e;
  if (
    typeof clientX !== "number" ||
    typeof clientY !== "number" ||
    typeof screenX !== "number" ||
    typeof screenY !== "number"
  ) {
    return false;
  }
  if (
    !Number.isFinite(clientX) ||
    !Number.isFinite(clientY) ||
    !Number.isFinite(screenX) ||
    !Number.isFinite(screenY)
  ) {
    return false;
  }

  // Keyboard activation (TAB + Enter/Space) produces zeroed coordinates
  if (clientX === 0 && clientY === 0 && screenX === 0 && screenY === 0) {
    return false;
  }

  // Порівнюємо clientX/Y (viewport) зі screenX/Y: pageY зростає при скролі й може
  // випадково зрівнятися зі screenY у реальному браузері.
  return (
    Math.round(clientX) === Math.round(screenX) &&
    Math.round(clientY) === Math.round(screenY)
  );
}

function meanAndStd(values: number[]): { mean: number; std: number } | null {
  if (values.length === 0) return null;
  const mean = values.reduce((acc, v) => acc + v, 0) / values.length;
  const variance =
    values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
  return { mean, std: Math.sqrt(variance) };
}

export class BehaviorTracker {
  private startedAt = 0;
  private points: PointerPoint[] = [];
  private keyTimestamps: number[] = [];
  private activeKeyDown = new Map<string, number>();
  private keyDwells: number[] = [];
  private movementZeroCount = 0;
  private movementTotalCount = 0;
  private coalescedMovesTotal = 0;
  private coalescedMultiCount = 0;
  private coalescedZeroCount = 0;
  private maxCoalescedLen = 0;
  private pointerDownCount = 0;
  private pointerDownZeroPressureCount = 0;
  private pointerDownTrustedCount = 0;
  private pointerDownZeroButtonsCount = 0;
  private pointerDownEmptyTypeCount = 0;
  private pointerDownSeen = false;
  private clickWithoutPointerDown = false;
  private mozInputSourceZeroCount = 0;
  private maxEventTimeDriftMs: number | null = null;
  private untrustedEventCount = 0;
  private totalEventsObserved = 0;
  private touchEventsCount = 0;
  private scrollEventsCount = 0;
  private coordLeakCount = 0;
  private clickCoordLeak = false;
  private clickWithoutMouseMove = false;
  private clickDocumentHasFocus: boolean | null = null;
  private clickStackLeaks: string[] = [];
  private clickBareStackFiles: string[] = [];
  private attached = false;

  private clickIsTrusted: boolean | null = null;
  private clickPointerType: string | null = null;
  private clickDetail: number | null = null;
  private clickCoords: { x: number; y: number } | null = null;

  private onPointerMove = (e: PointerEvent) => {
    this.totalEventsObserved += 1;
    if (!e.isTrusted) this.untrustedEventCount += 1;
    const isTouch = e.pointerType === "touch";
    if (isTouch) this.touchEventsCount += 1;
    if (isCoordinateLeak(e, isTouch)) {
      this.coordLeakCount += 1;
    }

    if (
      !isTouch &&
      typeof e.movementX === "number" &&
      typeof e.movementY === "number"
    ) {
      this.movementTotalCount += 1;
      if (e.movementX === 0 && e.movementY === 0) {
        this.movementZeroCount += 1;
      }
    }

    if (!isTouch && typeof e.getCoalescedEvents === "function") {
      try {
        const coalesced = e.getCoalescedEvents();
        this.coalescedMovesTotal += 1;
        if (coalesced.length === 0) {
          this.coalescedZeroCount += 1;
        } else if (coalesced.length > 1) {
          this.coalescedMultiCount += 1;
        }
        if (coalesced.length > this.maxCoalescedLen) {
          this.maxCoalescedLen = coalesced.length;
        }
      } catch {
        // ignore unsupported coalesced inspection
      }
    }

    if (typeof e.timeStamp === "number" && Number.isFinite(e.timeStamp)) {
      const drift = Math.round(Math.abs(e.timeStamp - performance.now()));
      if (this.maxEventTimeDriftMs === null || drift > this.maxEventTimeDriftMs) {
        this.maxEventTimeDriftMs = drift;
      }
    }

    this.points.push({
      x: e.clientX,
      y: e.clientY,
      t: performance.now(),
    });
    if (this.points.length > MAX_POINTS) {
      this.points.shift();
    }
  };

  private onPointerDown = (e: PointerEvent) => {
    this.totalEventsObserved += 1;
    if (!e.isTrusted) this.untrustedEventCount += 1;
    this.pointerDownSeen = true;
    const isTouch = e.pointerType === "touch";
    if (isTouch) this.touchEventsCount += 1;
    if (isCoordinateLeak(e, isTouch)) {
      this.coordLeakCount += 1;
    }
    const mozInput = (e as unknown as { mozInputSource?: unknown }).mozInputSource;
    if (typeof mozInput === "number" && mozInput === 0) {
      this.mozInputSourceZeroCount += 1;
    }
    // Справжній pointerdown завжди має натиснуту кнопку (buttons > 0) і
    // непорожній pointerType; сирі CDP/скриптові події часто шлють 0 і "".
    if (e.isTrusted) {
      this.pointerDownTrustedCount += 1;
      if (typeof e.buttons === "number" && e.buttons === 0) {
        this.pointerDownZeroButtonsCount += 1;
      }
      if (e.pointerType === "") {
        this.pointerDownEmptyTypeCount += 1;
      }
    }
    if (!isTouch && e.pointerType === "mouse" && typeof e.pressure === "number") {
      this.pointerDownCount += 1;
      if (e.pressure === 0) {
        this.pointerDownZeroPressureCount += 1;
      }
    }
  };

  private onTouchStart = (e: TouchEvent) => {
    this.totalEventsObserved += 1;
    if (!e.isTrusted) this.untrustedEventCount += 1;
    this.touchEventsCount += 1;
  };

  private onWheel = (e: WheelEvent) => {
    this.totalEventsObserved += 1;
    if (!e.isTrusted) this.untrustedEventCount += 1;
    this.scrollEventsCount += 1;
  };

  private onKeyDown = (e: KeyboardEvent) => {
    this.totalEventsObserved += 1;
    if (!e.isTrusted) this.untrustedEventCount += 1;

    // Record timing only — never record key values
    const now = performance.now();
    this.keyTimestamps.push(now);
    if (this.keyTimestamps.length > MAX_KEY_TIMESTAMPS) {
      this.keyTimestamps.shift();
    }
    if (e.code && !this.activeKeyDown.has(e.code)) {
      this.activeKeyDown.set(e.code, now);
    }
  };

  private onKeyUp = (e: KeyboardEvent) => {
    if (!e.isTrusted) this.untrustedEventCount += 1;
    if (!e.code) return;
    const downAt = this.activeKeyDown.get(e.code);
    if (downAt !== undefined) {
      this.activeKeyDown.delete(e.code);
      const dwell = performance.now() - downAt;
      if (dwell >= 0 && dwell < 3000) {
        this.keyDwells.push(dwell);
        if (this.keyDwells.length > MAX_KEY_TIMESTAMPS) {
          this.keyDwells.shift();
        }
      }
    }
  };

  attach(): void {
    if (this.attached || typeof window === "undefined") return;
    this.attached = true;
    this.startedAt = performance.now();

    window.addEventListener("pointermove", this.onPointerMove, { passive: true });
    window.addEventListener("pointerdown", this.onPointerDown, { passive: true });
    window.addEventListener("touchstart", this.onTouchStart, { passive: true });
    window.addEventListener("wheel", this.onWheel, { passive: true });
    window.addEventListener("keydown", this.onKeyDown, { passive: true });
    window.addEventListener("keyup", this.onKeyUp, { passive: true });
  }

  detach(): void {
    if (!this.attached || typeof window === "undefined") return;
    this.attached = false;

    window.removeEventListener("pointermove", this.onPointerMove);
    window.removeEventListener("pointerdown", this.onPointerDown);
    window.removeEventListener("touchstart", this.onTouchStart);
    window.removeEventListener("wheel", this.onWheel);
    window.removeEventListener("keydown", this.onKeyDown);
    window.removeEventListener("keyup", this.onKeyUp);
  }

  /**
   * Починає нову вибірку: кожне сканування отримує лише власні події,
   * без накопичення з попередніх запусків.
   */
  reset(): void {
    this.startedAt = typeof performance !== "undefined" ? performance.now() : 0;
    this.points = [];
    this.keyTimestamps = [];
    this.activeKeyDown.clear();
    this.keyDwells = [];
    this.movementZeroCount = 0;
    this.movementTotalCount = 0;
    this.coalescedMovesTotal = 0;
    this.coalescedMultiCount = 0;
    this.coalescedZeroCount = 0;
    this.maxCoalescedLen = 0;
    this.pointerDownCount = 0;
    this.pointerDownZeroPressureCount = 0;
    this.pointerDownTrustedCount = 0;
    this.pointerDownZeroButtonsCount = 0;
    this.pointerDownEmptyTypeCount = 0;
    this.pointerDownSeen = false;
    this.clickWithoutPointerDown = false;
    this.mozInputSourceZeroCount = 0;
    this.maxEventTimeDriftMs = null;
    this.untrustedEventCount = 0;
    this.totalEventsObserved = 0;
    this.touchEventsCount = 0;
    this.scrollEventsCount = 0;
    this.coordLeakCount = 0;
    this.clickCoordLeak = false;
    this.clickWithoutMouseMove = false;
    this.clickDocumentHasFocus = null;
    this.clickStackLeaks = [];
    this.clickBareStackFiles = [];
    this.clickIsTrusted = null;
    this.clickPointerType = null;
    this.clickDetail = null;
    this.clickCoords = null;
  }

  getLiveStats(): {
    pointsCount: number;
    elapsedSeconds: number;
    untrustedCount: number;
  } {
    const elapsedMs = this.startedAt > 0 ? performance.now() - this.startedAt : 0;
    return {
      pointsCount: this.points.length,
      elapsedSeconds: Number((elapsedMs / 1000).toFixed(1)),
      untrustedCount: this.untrustedEventCount,
    };
  }

  recordTriggerClick(event: {
    isTrusted: boolean;
    clientX: number;
    clientY: number;
    detail: number;
    pointerType?: string;
    pageX?: number;
    pageY?: number;
    screenX?: number;
    screenY?: number;
    mozInputSource?: number;
  }): void {
    this.totalEventsObserved += 1;
    if (!event.isTrusted) this.untrustedEventCount += 1;
    this.clickIsTrusted = event.isTrusted;
    this.clickPointerType = event.pointerType ?? null;
    this.clickDetail = event.detail;
    this.clickCoords = {
      x: Math.round(event.clientX),
      y: Math.round(event.clientY),
    };

    const isTouch = event.pointerType === "touch";
    this.clickCoordLeak = isCoordinateLeak(event, isTouch);
    if (this.clickCoordLeak) {
      this.coordLeakCount += 1;
    }

    this.clickWithoutMouseMove =
      this.points.length === 0 &&
      !isTouch &&
      (event.clientX !== 0 || event.clientY !== 0);
    this.clickWithoutPointerDown =
      !this.pointerDownSeen &&
      !isTouch &&
      event.detail > 0 &&
      (event.clientX !== 0 || event.clientY !== 0);
    if (
      typeof event.mozInputSource === "number" &&
      event.mozInputSource === 0 &&
      (event.detail > 0 || event.pointerType === "mouse" || isTouch)
    ) {
      this.mozInputSourceZeroCount += 1;
    }

    this.clickDocumentHasFocus =
      typeof document !== "undefined" && typeof document.hasFocus === "function"
        ? document.hasFocus()
        : null;

    const stackCheck = inspectStackForLeaks(new Error("click_probe").stack);
    this.clickStackLeaks = stackCheck.automationFrames;
    this.clickBareStackFiles = stackCheck.bareFiles;
  }

  snapshot(): BehaviorProbeData {
    const now = typeof performance !== "undefined" ? performance.now() : 0;
    const elapsedMs = this.startedAt > 0 ? Math.max(0, Math.round(now - this.startedAt)) : 0;

    let totalDistancePx = 0;
    let microMoveCount = 0;
    const speeds: number[] = [];
    const dts: number[] = [];
    const angles: number[] = [];

    for (let i = 1; i < this.points.length; i += 1) {
      const p0 = this.points[i - 1];
      const p1 = this.points[i];
      const dx = p1.x - p0.x;
      const dy = p1.y - p0.y;
      const dist = Math.hypot(dx, dy);
      const dt = p1.t - p0.t;

      totalDistancePx += dist;
      if (dist > 0 && dist <= 3) {
        microMoveCount += 1;
      }
      if (dt > 0) {
        dts.push(dt);
        if (dist > 0) {
          speeds.push(dist / dt);
        }
      }
      if (dist > 1) {
        angles.push(Math.atan2(dy, dx));
      }
    }

    let straightnessRatio: number | null = null;
    if (this.points.length >= 2 && totalDistancePx > 10) {
      const first = this.points[0];
      const last = this.points[this.points.length - 1];
      const net = Math.hypot(last.x - first.x, last.y - first.y);
      straightnessRatio = Number((net / totalDistancePx).toFixed(4));
    }

    let collinearRatio: number | null = null;
    if (angles.length >= 2) {
      let collinearCount = 0;
      for (let i = 1; i < angles.length; i += 1) {
        let diff = Math.abs(angles[i] - angles[i - 1]);
        if (diff > Math.PI) diff = 2 * Math.PI - diff;
        if (diff < 0.035) {
          collinearCount += 1;
        }
      }
      collinearRatio = Number((collinearCount / (angles.length - 1)).toFixed(4));
    }

    const speedStats = meanAndStd(speeds);
    const avgSpeedPxPerMs = speedStats
      ? Number(speedStats.mean.toFixed(4))
      : null;
    const speedCv =
      speedStats && speedStats.mean > 0
        ? Number((speedStats.std / speedStats.mean).toFixed(4))
        : null;

    let accelSignChanges = 0;
    let prevSign = 0;
    for (let i = 1; i < speeds.length; i += 1) {
      const delta = speeds[i] - speeds[i - 1];
      const sign = delta > 0.01 ? 1 : delta < -0.01 ? -1 : 0;
      if (sign !== 0) {
        if (prevSign !== 0 && sign !== prevSign) {
          accelSignChanges += 1;
        }
        prevSign = sign;
      }
    }

    const dtStats = meanAndStd(dts);
    const dtStdMs = dtStats ? Number(dtStats.std.toFixed(3)) : null;

    // Keyboard intervals (0 < dt < 2000ms)
    const keyIntervals: number[] = [];
    for (let i = 1; i < this.keyTimestamps.length; i += 1) {
      const dt = this.keyTimestamps[i] - this.keyTimestamps[i - 1];
      if (dt > 0 && dt < 2000) {
        keyIntervals.push(dt);
      }
    }
    const keyStats = meanAndStd(keyIntervals);
    const dwellStats = meanAndStd(this.keyDwells);

    return {
      elapsedMs,
      clickIsTrusted: this.clickIsTrusted,
      clickPointerType: this.clickPointerType,
      clickDetail: this.clickDetail,
      clickCoords: this.clickCoords,
      untrustedEventCount: this.untrustedEventCount,
      totalEventsObserved: this.totalEventsObserved,
      coordLeakCount: this.coordLeakCount,
      clickCoordLeak: this.clickCoordLeak,
      clickWithoutMouseMove: this.clickWithoutMouseMove,
      clickWithoutPointerDown: this.clickWithoutPointerDown,
      clickDocumentHasFocus: this.clickDocumentHasFocus,
      clickStackLeaks: this.clickStackLeaks,
      clickBareStackFiles: this.clickBareStackFiles,
      mouse: {
        pointsCount: this.points.length,
        totalDistancePx: Number(totalDistancePx.toFixed(1)),
        straightnessRatio,
        collinearRatio,
        microMoveCount,
        avgSpeedPxPerMs,
        speedCv,
        accelSignChanges,
        dtStdMs,
        movementZeroCount: this.movementZeroCount,
        movementTotalCount: this.movementTotalCount,
        coalescedMovesTotal: this.coalescedMovesTotal,
        coalescedMultiCount: this.coalescedMultiCount,
        coalescedZeroCount: this.coalescedZeroCount,
        maxCoalescedLen: this.maxCoalescedLen,
        pointerDownCount: this.pointerDownCount,
        pointerDownZeroPressureCount: this.pointerDownZeroPressureCount,
        pointerDownTrustedCount: this.pointerDownTrustedCount,
        pointerDownZeroButtonsCount: this.pointerDownZeroButtonsCount,
        pointerDownEmptyTypeCount: this.pointerDownEmptyTypeCount,
        mozInputSourceZeroCount: this.mozInputSourceZeroCount,
        maxEventTimeDriftMs: this.maxEventTimeDriftMs,
      },
      touchEventsCount: this.touchEventsCount,
      scrollEventsCount: this.scrollEventsCount,
      keyboard: {
        intervalsCount: keyIntervals.length,
        meanIntervalMs: keyStats ? Number(keyStats.mean.toFixed(2)) : null,
        stdIntervalMs: keyStats ? Number(keyStats.std.toFixed(2)) : null,
        minIntervalMs:
          keyIntervals.length > 0
            ? Number(Math.min(...keyIntervals).toFixed(2))
            : null,
        dwellCount: this.keyDwells.length,
        meanDwellMs: dwellStats ? Number(dwellStats.mean.toFixed(2)) : null,
        stdDwellMs: dwellStats ? Number(dwellStats.std.toFixed(2)) : null,
      },
    };
  }
}
