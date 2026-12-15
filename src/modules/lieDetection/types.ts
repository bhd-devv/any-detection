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
  wow64?: boolean | null;
  formFactors?: string[];
  allHighEntropyEmpty: boolean;
}

export interface RealmScreenSnapshot {
  width: number;
  height: number;
  availWidth: number;
  availHeight: number;
  colorDepth: number;
  devicePixelRatio: number;
}

export interface RealmHttpEcho {
  ok: boolean;
  ua: string | null;
  secChUa: string | null;
  secChPlatform: string | null;
  secChMobile: string | null;
  secChPlatformVersion?: string | null;
  secChArch?: string | null;
  secChBitness?: string | null;
  secChModel?: string | null;
  secChFullVersionList?: string | null;
  secChWow64?: string | null;
  secChFormFactors?: string | null;
  acceptLanguage: string | null;
  secFetchDest?: string | null;
}

export interface WorkerIntegritySnapshot {
  evalToStringLength: number | null;
  errorStackStyle: "v8" | "at_symbol" | "other";
  fnToStringNative: boolean | null;
  navigatorUaGetterNative: boolean | null;
  navigatorOwnProps: string[];
}

export interface RealmSnapshot {
  supported: boolean;
  error?: string;
  userAgent: string | null;
  platform: string | null;
  oscpu?: string | null;
  hardwareConcurrency: number | null;
  deviceMemory: number | null;
  languages: string[];
  language: string | null;
  timezone: string | null;
  timezoneOffsetMinutes: number | null;
  temporalTimeZone?: string | null;
  temporalOffsetMinutes?: number | null;
  screen?: RealmScreenSnapshot | null;
  locale: string | null;
  webgl: WebGlInfo | null;
  webdriver: boolean | null;
  hasWebdriverProp: boolean;
  userAgentData?: WorkerUaDataSnapshot | null;
  httpEcho?: RealmHttpEcho | null;
  workerIntegrity?: WorkerIntegritySnapshot | null;
}

export interface RealmConsistencyPayload {
  main: RealmSnapshot;
  iframe: RealmSnapshot;
  behemothIframe?: RealmSnapshot;
  srcdocIframe?: RealmSnapshot;
  worker: RealmSnapshot;
  nestedWorker?: RealmSnapshot;
  moduleWorker?: RealmSnapshot;
  sharedWorker: RealmSnapshot;
  serviceWorker?: RealmSnapshot;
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
  nameDescriptorValid?: boolean | null;
  lengthDescriptorValid?: boolean | null;
  illegalReceiverThrowsTypeError: boolean | null;
  descriptorConfigurable: boolean | null;
  cyclicProtoCaught: boolean | null;
  objectCreateToStringThrows: boolean | null;
  objectCreateToStringV8FrameOk: boolean | null;
  reflectOwnKeysValid: boolean | null;
  newInstanceThrowsTypeError?: boolean | null;
  classExtendsThrowsTypeError?: boolean | null;
  nullProtoToStringThrows?: boolean | null;
  strictArgsCallerThrows?: boolean | null;
  automationStackFrame: string | null;
  issues: string[];
}

export interface PrototypeTamperPayload {
  fnToStringHealthy: boolean;
  fnToStringCrossRealmMatch: boolean | null;
  behemothToStringMatch: boolean | null;
  srcdocSharesRealm: boolean | null;
  navigatorOwnProps: string[];
  navigatorOwnSymbolsCount?: number;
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
  wow64?: boolean | null;
  formFactors?: string[];
  error?: string;
}

export interface IntlInfo {
  locale: string | null;
  timeZone: string | null;
  temporalTimeZone?: string | null;
  temporalOffsetMinutes?: number | null;
  calendar: string | null;
  numberingSystem: string | null;
}

export interface NavigatorIdentityInfo {
  platform: string;
  vendor: string;
  productSub: string;
  oscpu: string | null;
  buildID: string | null;
  appVersion?: string;
  hasNavigatorConnection?: boolean;
  hasWebkitAppRegion?: boolean;
  hasMozFocusRing?: boolean;
  globalPrivacyControl?: boolean | null;
}

export interface CrossIntlInfo {
  dateTimeFormat: string | null;
  numberFormat: string | null;
  collator: string | null;
  pluralRules: string | null;
  relativeTimeFormat: string | null;
  listFormat: string | null;
  segmenter?: string | null;
  durationFormat?: string | null;
}

export interface IntlBuildInfo {
  supportedTimeZonesCount: number | null;
  hasEuropeKyiv: boolean | null;
  displayNameUs: string | null;
  datePartsCount: number | null;
  timeZoneNameLong: string | null;
  dateToLocaleMatch?: boolean | null;
}

export interface LieDetectionSubmission {
  realms: RealmConsistencyPayload;
  prototypes: PrototypeTamperPayload;
  userAgentData: HighEntropyUaData;
  intl: IntlInfo;
  intlBuild?: IntlBuildInfo;
  navigatorUserAgent: string;
  navigatorLanguages: string[];
  navigatorIdentity?: NavigatorIdentityInfo;
  crossIntl?: CrossIntlInfo;
  clockOriginDriftMs?: number | null;
  /** id фічі рушія → чи доступна (перевірка версії ядра). */
  versionFeatures?: Record<string, boolean>;
}
