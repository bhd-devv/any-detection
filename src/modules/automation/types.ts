export interface WebDriverProbeData {
  webdriver: boolean | null;
  webdriverTypeof: "boolean" | "undefined" | "other";
  hasWebdriverProp: boolean;
  navigatorOwnProps: string[];
  hasOwnWebdriverOnInstance: boolean;
  webdriverWritable: boolean | null;
  pwInitScriptsDetected: boolean;
  exposeFunctionLeaks: string[];
  cdpBindingGlobals: string[];
  artifacts: string[];
  firefoxAutomationArtifacts?: string[];
  documentAttributes: string[];
  protoWebdriverDescValid?: boolean | null;
  protoWebdriverIssues?: string[];
}

export interface DocumentInterceptionData {
  supported: boolean;
  intercepted: boolean;
  nextHopProtocol: string | null;
  transferSize: number | null;
  deliveryType: string | null;
  workerStart: number | null;
}

export interface IpcFloodingData {
  supported: boolean;
  applied: number | null;
  disabled: boolean;
  error?: string;
}

export interface CdpProbeData {
  runtimeEnableDetected: boolean;
  workerRuntimeEnableDetected?: boolean;
  errorStackGetterTriggered: boolean;
  prepareStackTraceTriggered: boolean;
  prepareStackTraceSkipped: boolean;
  errorNameGetterCount: number;
  extraNameLookupsDetected: boolean;
  domElementIdGetterTriggered?: boolean;
  sourceUrlLeaks: string[];
  bareSourceUrlFiles: string[];
  documentInterception: DocumentInterceptionData;
  ipcFlooding: IpcFloodingData;
  navTiming?: {
    supported: boolean;
    fetchStart: number | null;
    responseEnd: number | null;
    transferSize: number | null;
    duration?: number | null;
    anomalous: boolean;
  };
}

export interface HeadlessEnvProbeData {
  isChromium: boolean;
  chromiumMajor: number | null;
  hasHeadlessUa: boolean;
  hasWindowChrome: boolean;
  connectionRtt: number | null;
  pluginsCount: number;
  isValidPluginArray: boolean;
  pluginOverflowValid: boolean | null;
  pluginSelfRefValid: boolean | null;
  pdfViewerEnabled: boolean | null;
  pluginNames?: string[];
  mimeTypesCount?: number;
  mimeTypeNames?: string[];
  mozInnerScreen?: {
    innerScreenX: number;
    innerScreenY: number;
    screenX: number;
    screenY: number;
    outerWidth: number;
    outerHeight: number;
    innerWidth: number;
    innerHeight: number;
    documentHidden: boolean;
  } | null;
  rafCadence?: {
    supported: boolean;
    skippedHidden: boolean;
    framesCount: number;
    meanDtMs: number | null;
    stdDtMs: number | null;
    minDtMs: number | null;
    maxDtMs: number | null;
    subMsCount: number;
  };
  anyPointerValues: string[];
  viewportWidth: number;
  viewportHeight: number;
  screenWidth: number;
  screenHeight: number;
  activeTextLight: string | null;
  forcedColorsActive: boolean;
  maxTouchPoints: number;
  navigatorPlatform: string;
  navigatorVendor: string;
  hasUserAgentData: boolean;
  userAgentDataMobile: boolean | null;
  userAgentDataBrands: string[];
  userAgentDataFullBrands: string[];
  windowChromeShape?: {
    present: boolean;
    ownKeysCount: number;
    hasApp: boolean;
    hasCsi: boolean;
    hasLoadTimes: boolean;
    hasRuntime: boolean;
    csiNative: boolean | null;
    hasRuntimeOnMessage?: boolean;
    hasRuntimeConnect?: boolean;
    /** Власні ключі window.chrome (у Chrome: loadTimes, csi, app). */
    keys?: string[];
    loadTimesNative?: boolean | null;
    /** Кількість ключів у loadTimes() (у Chrome 13). */
    loadTimesKeysCount?: number | null;
    loadTimesConnectionInfo?: string | null;
    loadTimesRequestTimeDeltaMs?: number | null;
    /** csi().startE − performance.timeOrigin, мс (у Chrome ≈ 0). */
    csiStartDeltaMs?: number | null;
    csiPageT?: number | null;
    appIsInstalled?: boolean | null;
  };
  creepHeuristics?: {
    detachedSrcdocContentWindow: boolean;
    highChromeKeyIndex: boolean;
    badChromeRuntime: boolean;
    uaDataPlatformBlank: boolean;
    noTaskbar: boolean;
    vvpMatchesScreen: boolean;
    noWebShare: boolean;
    prefersLightColor: boolean;
    hasHeadlessAppVersion: boolean;
    pluginLies: string[];
  };
}

export interface PermissionsProbeData {
  notificationPermission: "default" | "granted" | "denied" | "unsupported";
  permissionsQueryState:
    | "prompt"
    | "granted"
    | "denied"
    | "unsupported"
    | "error";
  matrix?: Record<string, "granted" | "prompt" | "denied" | "type_error" | "error">;
  invalidPermAccepted?: boolean;
  error?: string;
}

export interface BehaviorProbeData {
  elapsedMs: number;
  clickIsTrusted: boolean | null;
  clickPointerType: string | null;
  clickDetail: number | null;
  clickCoords: { x: number; y: number } | null;
  untrustedEventCount: number;
  totalEventsObserved: number;
  coordLeakCount: number;
  clickCoordLeak: boolean;
  clickWithoutMouseMove: boolean;
  clickWithoutPointerDown?: boolean;
  clickStackLeaks: string[];
  clickBareStackFiles: string[];
  clickDocumentHasFocus?: boolean | null;
  mouse: {
    pointsCount: number;
    totalDistancePx: number;
    straightnessRatio: number | null;
    collinearRatio: number | null;
    microMoveCount: number;
    avgSpeedPxPerMs: number | null;
    speedCv: number | null;
    accelSignChanges: number;
    dtStdMs: number | null;
    movementZeroCount?: number;
    movementTotalCount?: number;
    coalescedMovesTotal?: number;
    coalescedMultiCount?: number;
    coalescedZeroCount?: number;
    maxCoalescedLen?: number;
    pointerDownCount?: number;
    pointerDownZeroPressureCount?: number;
    pointerDownTrustedCount?: number;
    /** Довірені pointerdown із buttons === 0 (неможливо для реального натискання). */
    pointerDownZeroButtonsCount?: number;
    /** Довірені pointerdown із pointerType === "". */
    pointerDownEmptyTypeCount?: number;
    mozInputSourceZeroCount?: number;
    maxEventTimeDriftMs?: number | null;
  };
  touchEventsCount: number;
  scrollEventsCount: number;
  keyboard: {
    intervalsCount: number;
    meanIntervalMs: number | null;
    stdIntervalMs: number | null;
    minIntervalMs: number | null;
    dwellCount?: number;
    meanDwellMs?: number | null;
    stdDwellMs?: number | null;
  };
}

export interface AutomationSubmission {
  webdriver: WebDriverProbeData;
  cdp: CdpProbeData;
  headlessEnv: HeadlessEnvProbeData;
  permissions: PermissionsProbeData;
  behavior: BehaviorProbeData;
}
