"use client";

import type { BehaviorProbeData } from "@/modules/automation/types";

interface PointerPoint {
  x: number;
  y: number;
  t: number;
}

const MAX_POINTS = 500;
const MAX_KEY_TIMESTAMPS = 100;
const AUTOMATION_STACK_REGEX = /pptr:|UtilityScript\.|newHandler\.<computed>/;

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

function isCoordinateLeak(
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
  if (window.outerHeight - window.innerHeight <= 1) {
    // Fullscreen mode legitimately aligns page and screen coordinates
    return false;
  }

  const { pageX, pageY, screenX, screenY, clientX, clientY } = e;
  if (
    typeof pageX !== "number" ||
    typeof pageY !== "number" ||
    typeof screenX !== "number" ||
    typeof screenY !== "number"
  ) {
    return false;
  }
  if (!Number.isFinite(pageX) || !Number.isFinite(pageY) || !Number.isFinite(screenX) || !Number.isFinite(screenY)) {
    return false;
  }

  // Keyboard activation (TAB + Enter/Space) produces zeroed coordinates
  if (
    (clientX ?? 0) === 0 &&
    (clientY ?? 0) === 0 &&
    screenX === 0 &&
    screenY === 0
  ) {
    return false;
  }

  return (
    Math.round(pageX) === Math.round(screenX) &&
    Math.round(pageY) === Math.round(screenY)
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
  private untrustedEventCount = 0;
  private totalEventsObserved = 0;
  private touchEventsCount = 0;
  private scrollEventsCount = 0;
  private coordLeakCount = 0;
  private clickCoordLeak = false;
  private clickWithoutMouseMove = false;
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
    const isTouch = e.pointerType === "touch";
    if (isTouch) this.touchEventsCount += 1;
    if (isCoordinateLeak(e, isTouch)) {
      this.coordLeakCount += 1;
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
    this.keyTimestamps.push(performance.now());
    if (this.keyTimestamps.length > MAX_KEY_TIMESTAMPS) {
      this.keyTimestamps.shift();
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
  }

  detach(): void {
    if (!this.attached || typeof window === "undefined") return;
    this.attached = false;

    window.removeEventListener("pointermove", this.onPointerMove);
    window.removeEventListener("pointerdown", this.onPointerDown);
    window.removeEventListener("touchstart", this.onTouchStart);
    window.removeEventListener("wheel", this.onWheel);
    window.removeEventListener("keydown", this.onKeyDown);
  }

  /**
   * Починає нову вибірку: кожне сканування отримує лише власні події,
   * без накопичення з попередніх запусків.
   */
  reset(): void {
    this.startedAt = typeof performance !== "undefined" ? performance.now() : 0;
    this.points = [];
    this.keyTimestamps = [];
    this.untrustedEventCount = 0;
    this.totalEventsObserved = 0;
    this.touchEventsCount = 0;
    this.scrollEventsCount = 0;
    this.coordLeakCount = 0;
    this.clickCoordLeak = false;
    this.clickWithoutMouseMove = false;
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
      },
    };
  }
}
