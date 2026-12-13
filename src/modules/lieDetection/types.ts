export interface WebGlInfo {
  vendor: string | null;
  renderer: string | null;
  unmaskedVendor: string | null;
  unmaskedRenderer: string | null;
  via: "canvas" | "offscreen" | "none";
}

export interface WorkerUaDataSnapshot {
  supported: boolean;
  brands: Array<{ brand: string; version: string }>;
  mobile: boolean | null;
  platform: string | null;
  platformVersion: string | null;
  architecture: string | null;
  bitness: string | null;
  model: string | null;
  uaFullVersion: string | null;
  fullVersionList: Array<{ brand: string; version: string }>;
  allHighEntropyEmpty: boolean;
}

export interface RealmSnapshot {
  supported: boolean;
  error?: string;
  userAgent: string | null;
  platform: string | null;
  hardwareConcurrency: number | null;
  deviceMemory: number | null;
  languages: string[];
  language: string | null;
  timezone: string | null;
  timezoneOffsetMinutes: number | null;
  locale: string | null;
  webgl: WebGlInfo | null;
  webdriver: boolean | null;
  hasWebdriverProp: boolean;
  userAgentData?: WorkerUaDataSnapshot | null;
}

export interface RealmConsistencyPayload {
  main: RealmSnapshot;
  iframe: RealmSnapshot;
  behemothIframe?: RealmSnapshot;
  worker: RealmSnapshot;
  sharedWorker: RealmSnapshot;
}

export interface ApiIntegrityEntry {
  target: string;
  kind: "getter" | "method";
  exists: boolean;
  hasValueDescriptor: boolean;
  shadowedOnInstance: boolean;
  toStringNative: boolean;
  iframeToStringNative: boolean | null;
  hasOwnToString: boolean;
  hasOwnPrototype: boolean;
  nameValid: boolean;
  actualName: string | null;
  lengthValid: boolean;
  actualLength: number | null;
  illegalReceiverThrowsTypeError: boolean | null;
  descriptorConfigurable: boolean | null;
  cyclicProtoCaught: boolean | null;
  objectCreateToStringThrows: boolean | null;
  objectCreateToStringV8FrameOk: boolean | null;
  reflectOwnKeysValid: boolean | null;
  automationStackFrame: string | null;
  issues: string[];
}

export interface PrototypeTamperPayload {
  fnToStringHealthy: boolean;
  fnToStringCrossRealmMatch: boolean | null;
  behemothToStringMatch: boolean | null;
  srcdocSharesRealm: boolean | null;
  navigatorOwnProps: string[];
  entries: ApiIntegrityEntry[];
}

export interface HighEntropyUaData {
  supported: boolean;
  brands: Array<{ brand: string; version: string }>;
  mobile: boolean | null;
  platform: string | null;
  platformVersion: string | null;
  architecture: string | null;
  bitness: string | null;
  model: string | null;
  uaFullVersion: string | null;
  fullVersionList: Array<{ brand: string; version: string }>;
  error?: string;
}

export interface IntlInfo {
  locale: string | null;
  timeZone: string | null;
  calendar: string | null;
  numberingSystem: string | null;
}

export interface LieDetectionSubmission {
  realms: RealmConsistencyPayload;
  prototypes: PrototypeTamperPayload;
  userAgentData: HighEntropyUaData;
  intl: IntlInfo;
  navigatorUserAgent: string;
  navigatorLanguages: string[];
  /** id фічі рушія → чи доступна (перевірка версії ядра). */
  versionFeatures?: Record<string, boolean>;
}
