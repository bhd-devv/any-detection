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
  documentAttributes: string[];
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
  errorStackGetterTriggered: boolean;
  prepareStackTraceTriggered: boolean;
  prepareStackTraceSkipped: boolean;
  errorNameGetterCount: number;
  extraNameLookupsDetected: boolean;
  sourceUrlLeaks: string[];
  bareSourceUrlFiles: string[];
  documentInterception: DocumentInterceptionData;
  ipcFlooding: IpcFloodingData;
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
}

export interface PermissionsProbeData {
  notificationPermission: "default" | "granted" | "denied" | "unsupported";
  permissionsQueryState:
    | "prompt"
    | "granted"
    | "denied"
    | "unsupported"
    | "error";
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
  clickStackLeaks: string[];
  clickBareStackFiles: string[];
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
  };
  touchEventsCount: number;
  scrollEventsCount: number;
  keyboard: {
    intervalsCount: number;
    meanIntervalMs: number | null;
    stdIntervalMs: number | null;
    minIntervalMs: number | null;
  };
}

export interface AutomationSubmission {
  webdriver: WebDriverProbeData;
  cdp: CdpProbeData;
  headlessEnv: HeadlessEnvProbeData;
  permissions: PermissionsProbeData;
  behavior: BehaviorProbeData;
}
