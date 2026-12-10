/**
 * Static catalogs and hard limits for the permission audit component.
 *
 * Everything exported here is frozen: audit runs must never mutate shared
 * catalog state, which keeps concurrent audits (including worker threads that
 * load this same module) free of shared mutable state.
 */

export const CLASSIFICATION = Object.freeze({
  SINGLE_PURPOSE: 'single_purpose',
  MULTI_PURPOSE: 'multi_purpose',
  PERMISSION_SUPERSET: 'permission_superset',
  DYNAMIC: 'dynamic',
  UNKNOWN: 'unknown',
});

export const CLASSIFICATION_LABELS = Object.freeze({
  [CLASSIFICATION.SINGLE_PURPOSE]: '单一用途',
  [CLASSIFICATION.MULTI_PURPOSE]: '多用途',
  [CLASSIFICATION.PERMISSION_SUPERSET]: '权限超集',
  [CLASSIFICATION.DYNAMIC]: '动态申请',
  [CLASSIFICATION.UNKNOWN]: '无法判定',
});

export const DECISION = Object.freeze({
  ALLOW: 'allow',
  REVIEW: 'review',
  REJECT: 'reject',
});

export const SEVERITY = Object.freeze({
  ERROR: 'error',
  WARNING: 'warning',
  INFO: 'info',
});

/**
 * Issue codes are part of the stable, observable report contract. The review
 * pipeline and any external verifier can branch on these strings.
 */
export const ISSUE = Object.freeze({
  AUDIT_INTERNAL_ERROR: 'PERMISSION_AUDIT_INTERNAL_ERROR',
  MANIFEST_PARSE_ERROR: 'MANIFEST_PARSE_ERROR',
  MANIFEST_NOT_OBJECT: 'MANIFEST_NOT_OBJECT',
  MANIFEST_FIELD_TYPE: 'MANIFEST_FIELD_TYPE',
  MANIFEST_PERMISSION_ENTRY: 'MANIFEST_PERMISSION_ENTRY',
  MANIFEST_KEY_LIMIT: 'MANIFEST_KEY_LIMIT',
  MANIFEST_PERMISSION_LIMIT: 'MANIFEST_PERMISSION_LIMIT',
  MANIFEST_TEXT_TRUNCATED: 'MANIFEST_TEXT_TRUNCATED',
  MISSING_MANIFEST: 'MISSING_MANIFEST',
  MISSING_PURPOSE: 'MISSING_PURPOSE',
  FILE_LIMIT: 'CODE_SCAN_FILE_LIMIT',
  FILE_SIZE_TRUNCATED: 'CODE_SCAN_FILE_TRUNCATED',
  TOTAL_CODE_LIMIT: 'CODE_SCAN_TOTAL_LIMIT',
  TOKEN_LIMIT: 'CODE_SCAN_TOKEN_LIMIT',
  STATE_CAP: 'AUDIT_STATE_CAP',
  BROAD_HOST_ACCESS: 'BROAD_HOST_ACCESS',
  PERMISSION_SUPERSET: 'PERMISSION_SUPERSET',
  CRITICAL_CAPABILITY: 'CRITICAL_CAPABILITY',
  DYNAMIC_REQUEST: 'DYNAMIC_PERMISSION_REQUEST',
  DYNAMIC_BROAD_GRANT: 'DYNAMIC_BROAD_GRANT',
  OBFUSCATED_SIGNAL: 'OBFUSCATED_PERMISSION_SIGNAL',
  MULTI_PURPOSE: 'MULTI_PURPOSE_DECLARED',
  SINGLE_PURPOSE: 'SINGLE_PURPOSE_MATCH',
});

/**
 * Default resource caps. These are deliberately small: the auditor is a
 * cheap pre-filter inside the review pipeline and must never be able to grow
 * memory or scan time without bound on hostile input.
 */
export const DEFAULT_LIMITS = Object.freeze({
  maxManifestBytes: 4 * 1024 * 1024,
  maxManifestKeys: 1024,
  maxPermissionEntries: 256,
  maxPermissionNameLength: 512,
  maxTextLength: 4096,
  maxPurposeTextBytes: 16 * 1024,
  maxFiles: 256,
  maxFileBytes: 512 * 1024,
  maxTotalCodeBytes: 8 * 1024 * 1024,
  maxCodeTokensPerFile: 256,
  maxCallWindow: 2048,
  maxStateEntries: 4096,
  maxStateBytes: 4 * 1024 * 1024,
});

/**
 * Absolute ceilings: callers may tighten limits but never raise them past
 * these values. This is the hard upper bound on audit state/input occupancy.
 */
export const HARD_CEILINGS = Object.freeze({
  maxManifestBytes: 64 * 1024 * 1024,
  maxManifestKeys: 10000,
  maxPermissionEntries: 4096,
  maxPermissionNameLength: 4096,
  maxTextLength: 65536,
  maxPurposeTextBytes: 256 * 1024,
  maxFiles: 2000,
  maxFileBytes: 16 * 1024 * 1024,
  maxTotalCodeBytes: 64 * 1024 * 1024,
  maxCodeTokensPerFile: 2048,
  maxCallWindow: 16 * 1024,
  maxStateEntries: 65536,
  maxStateBytes: 32 * 1024 * 1024,
});

/** Capacity of the reusable shared state used by pipeline-wide audits. */
export const SHARED_KEY_CAPACITY = 1024;

/** Manifest fields that carry permission grants (MV2/MV3, Firefox/Chrome). */
export const PERMISSION_FIELDS = Object.freeze([
  'permissions',
  'optional_permissions',
  'host_permissions',
  'optional_host_permissions',
]);

export const STATIC_PERMISSION_FIELDS = Object.freeze([
  'permissions',
  'host_permissions',
]);

export const DYNAMIC_PERMISSION_FIELDS = Object.freeze([
  'optional_permissions',
  'optional_host_permissions',
]);

/**
 * Capability tags. A permission may map to several tags; the policy layer
 * compares requested tags against the tags justified by the declared purpose.
 */
export const TAGS = Object.freeze({
  WEB_ALL_CONTENT: 'web_all_content',
  SCRIPT_EXECUTION: 'script_execution',
  REQUEST_INTERCEPT: 'request_intercept',
  COOKIE_ACCESS: 'cookie_access',
  NAVIGATION_HISTORY: 'navigation_history',
  TAB_METADATA: 'tab_metadata',
  DEBUGGER_CONTROL: 'debugger_control',
  PROXY_CONTROL: 'proxy_control',
  MANAGEMENT_CONTROL: 'management_control',
  PRIVACY_CONTROL: 'privacy_control',
  NATIVE_MESSAGING: 'native_messaging',
  NETWORK_RULES: 'network_rules',
  USER_GESTURE_SCOPE: 'user_gesture_scope',
  CLIPBOARD_READ: 'clipboard_read',
  GEOLOCATION: 'geolocation',
  DOWNLOADS: 'downloads',
  HISTORY: 'history',
  TOP_SITES: 'top_sites',
  BOOKMARKS: 'bookmarks',
  SESSIONS: 'sessions',
  BROWSING_DATA: 'browsing_data',
  LOCAL_STORAGE: 'local_storage',
  ALARMS: 'alarms',
  NOTIFICATIONS: 'notifications',
  CONTEXT_MENUS: 'context_menus',
  COMMANDS: 'commands',
  SIDE_PANEL: 'side_panel',
  UI: 'ui_capability',
  CONTAINERS: 'containers',
  IDENTITY: 'identity',
  FILE_ACCESS: 'file_access',
});

/**
 * Known extension permission -> capability tags. Unknown permission names are
 * treated as generic (not automatically dangerous), but host patterns and the
 * explicit critical list below always participate in the superset decision.
 */
export const PERMISSION_TAGS = Object.freeze({
  '<all_urls>': [TAGS.WEB_ALL_CONTENT],
  activeTab: [TAGS.USER_GESTURE_SCOPE],
  scripting: [TAGS.SCRIPT_EXECUTION],
  tabs: [TAGS.TAB_METADATA],
  tabGroups: [TAGS.TAB_METADATA],
  webNavigation: [TAGS.NAVIGATION_HISTORY],
  webRequest: [TAGS.REQUEST_INTERCEPT],
  webRequestBlocking: [TAGS.REQUEST_INTERCEPT],
  webRequestFilterResponse: [TAGS.REQUEST_INTERCEPT],
  declarativeNetRequest: [TAGS.NETWORK_RULES],
  declarativeNetRequestWithHostAccess: [
    TAGS.NETWORK_RULES,
    TAGS.WEB_ALL_CONTENT,
  ],
  declarativeNetRequestFeedback: [TAGS.NETWORK_RULES],
  cookies: [TAGS.COOKIE_ACCESS],
  debugger: [TAGS.DEBUGGER_CONTROL],
  devtools: [TAGS.DEBUGGER_CONTROL],
  proxy: [TAGS.PROXY_CONTROL],
  management: [TAGS.MANAGEMENT_CONTROL],
  privacy: [TAGS.PRIVACY_CONTROL],
  nativeMessaging: [TAGS.NATIVE_MESSAGING],
  clipboardRead: [TAGS.CLIPBOARD_READ],
  clipboardWrite: [TAGS.UI],
  geolocation: [TAGS.GEOLOCATION],
  downloads: [TAGS.DOWNLOADS],
  'downloads.open': [TAGS.DOWNLOADS],
  history: [TAGS.HISTORY],
  topSites: [TAGS.TOP_SITES],
  bookmarks: [TAGS.BOOKMARKS],
  sessions: [TAGS.SESSIONS],
  browsingData: [TAGS.BROWSING_DATA],
  storage: [TAGS.LOCAL_STORAGE],
  unlimitedStorage: [TAGS.LOCAL_STORAGE],
  alarms: [TAGS.ALARMS],
  notifications: [TAGS.NOTIFICATIONS],
  contextMenus: [TAGS.CONTEXT_MENUS],
  menus: [TAGS.CONTEXT_MENUS],
  commands: [TAGS.COMMANDS],
  sidePanel: [TAGS.SIDE_PANEL],
  action: [TAGS.UI],
  browser_action: [TAGS.UI],
  page_action: [TAGS.UI],
  contextualIdentities: [TAGS.CONTAINERS],
  identity: [TAGS.IDENTITY],
  'identity.email': [TAGS.IDENTITY],
  theme: [TAGS.UI],
  csp: [TAGS.UI],
  favicon: [TAGS.UI],
  fontSettings: [TAGS.UI],
  search: [TAGS.UI],
  units: [TAGS.UI],
  urlbar: [TAGS.UI],
  activityLog: [TAGS.MANAGEMENT_CONTROL],
  accounts: [TAGS.IDENTITY],
  networkStatus: [TAGS.UI],
  DNS: [TAGS.REQUEST_INTERCEPT],
});

/** Tags that alone justify a reject when not covered by the purpose. */
export const CRITICAL_TAGS = Object.freeze(
  new Set([
    TAGS.WEB_ALL_CONTENT,
    TAGS.REQUEST_INTERCEPT,
    TAGS.COOKIE_ACCESS,
    TAGS.DEBUGGER_CONTROL,
    TAGS.PROXY_CONTROL,
    TAGS.NATIVE_MESSAGING,
    TAGS.MANAGEMENT_CONTROL,
  ])
);

/**
 * Purpose profiles. Keyword matching is deliberately multilingual because
 * the review queue contains both English and Chinese listings. Each profile
 * declares the capability tags and host breadth its purpose legitimately
 * requires; the policy only flags capabilities OUTSIDE that union.
 */
export const PURPOSE_PROFILES = Object.freeze([
  {
    id: 'ad_blocking',
    keywords: [
      'adblock',
      'ad block',
      'ad-block',
      'ad blocker',
      'ad-blocker',
      'block ads',
      'ads blocker',
      'advertisement blocker',
      'ublock',
      'adguard',
      'adblock plus',
      '广告拦截',
      '广告屏蔽',
      '拦截广告',
      '屏蔽广告',
      '广告过滤',
      '去除广告',
      '去广告',
      '弹窗拦截',
      'tracker blocker',
      'anti-tracking',
      '跟踪防护',
      '隐私拦截',
    ],
    tags: [
      TAGS.NETWORK_RULES,
      TAGS.REQUEST_INTERCEPT,
      TAGS.WEB_ALL_CONTENT,
      TAGS.TAB_METADATA,
      TAGS.LOCAL_STORAGE,
      TAGS.UI,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'translation',
    keywords: [
      'translate',
      'translation',
      'translator',
      'google translate',
      '翻译',
      '网页翻译',
      '划词翻译',
      '双语翻译',
      '词典翻译',
    ],
    tags: [
      TAGS.WEB_ALL_CONTENT,
      TAGS.SCRIPT_EXECUTION,
      TAGS.USER_GESTURE_SCOPE,
      TAGS.LOCAL_STORAGE,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'screenshot_capture',
    keywords: [
      'screenshot',
      'screen capture',
      'capture screenshot',
      'full page capture',
      '截图',
      '截屏',
      '网页截图',
      '长截图',
      '整页截图',
      '屏幕捕获',
    ],
    tags: [
      TAGS.WEB_ALL_CONTENT,
      TAGS.SCRIPT_EXECUTION,
      TAGS.USER_GESTURE_SCOPE,
      TAGS.TAB_METADATA,
      TAGS.DOWNLOADS,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'password_manager',
    keywords: [
      'password manager',
      'password vault',
      'passwords',
      'autofill',
      'auto-fill',
      'credential',
      '密码管理',
      '密码箱',
      '密码管理器',
      '自动填充',
      '账号密码',
      '口令管理',
    ],
    tags: [
      TAGS.WEB_ALL_CONTENT,
      TAGS.SCRIPT_EXECUTION,
      TAGS.USER_GESTURE_SCOPE,
      TAGS.LOCAL_STORAGE,
      TAGS.IDENTITY,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'web_clipper',
    keywords: [
      'web clipper',
      'clipper',
      'clip web',
      'save page',
      'save to notion',
      'save to evernote',
      'onenote clipper',
      'web capture',
      '网页剪藏',
      '剪藏',
      '摘录',
      '网页保存',
      '收藏网页',
      '笔记剪辑',
      'clip',
      'clipping',
      'clip articles',
      'clip from',
      'highlight',
      'highlights',
      '文章摘录',
    ],
    tags: [
      TAGS.WEB_ALL_CONTENT,
      TAGS.SCRIPT_EXECUTION,
      TAGS.LOCAL_STORAGE,
      TAGS.DOWNLOADS,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'dark_mode',
    keywords: [
      'dark mode',
      'dark theme',
      'night mode',
      'dark reader',
      'eye care',
      '深色模式',
      '夜间模式',
      '暗黑模式',
      '护眼模式',
      '深色主题',
    ],
    tags: [TAGS.WEB_ALL_CONTENT, TAGS.SCRIPT_EXECUTION, TAGS.LOCAL_STORAGE],
    hostBreadth: 'broad',
  },
  {
    id: 'user_script_manager',
    keywords: [
      'userscript',
      'user script',
      'user-script',
      'tampermonkey',
      'greasemonkey',
      'violentmonkey',
      'script manager',
      '油猴',
      '脚本管理器',
      '用户脚本',
    ],
    tags: [TAGS.WEB_ALL_CONTENT, TAGS.SCRIPT_EXECUTION, TAGS.LOCAL_STORAGE],
    hostBreadth: 'broad',
  },
  {
    id: 'accessibility_readaloud',
    keywords: [
      'read aloud',
      'text to speech',
      'text-to-speech',
      'tts',
      'screen reader',
      'accessibility',
      '朗读',
      '语音朗读',
      '文字转语音',
      '无障碍',
      '读屏',
      '网页朗读',
    ],
    tags: [
      TAGS.WEB_ALL_CONTENT,
      TAGS.SCRIPT_EXECUTION,
      TAGS.USER_GESTURE_SCOPE,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'grammar_writing',
    keywords: [
      'grammar',
      'spell checker',
      'spellcheck',
      'writing assistant',
      'grammar checker',
      '语法检查',
      '拼写检查',
      '写作助手',
      '英文写作',
    ],
    tags: [TAGS.WEB_ALL_CONTENT, TAGS.SCRIPT_EXECUTION],
    hostBreadth: 'broad',
  },
  {
    id: 'video_downloader',
    keywords: [
      'video downloader',
      'download video',
      'video grabber',
      'media downloader',
      '视频下载',
      '下载视频',
      '视频抓取',
      'youtube 下载',
      '哔哩哔哩下载',
    ],
    tags: [
      TAGS.REQUEST_INTERCEPT,
      TAGS.WEB_ALL_CONTENT,
      TAGS.DOWNLOADS,
      TAGS.TAB_METADATA,
    ],
    hostBreadth: 'specific',
    domainHints: [
      'youtube.com',
      'youtu.be',
      'vimeo.com',
      'bilibili.com',
      'bilivideo.com',
      'douyin.com',
      'tiktok.com',
      'facebook.com',
      'twitch.tv',
      'instagram.com',
      'twitter.com',
      'x.com',
      'dailymotion.com',
      'youku.com',
      'iqiyi.com',
    ],
  },
  {
    id: 'shopping_coupon',
    keywords: [
      'coupon',
      'promo code',
      'price comparison',
      'shopping assistant',
      'cashback',
      '优惠券',
      '比价',
      '购物助手',
      '返利',
      '折扣',
    ],
    tags: [TAGS.WEB_ALL_CONTENT, TAGS.REQUEST_INTERCEPT, TAGS.LOCAL_STORAGE],
    hostBreadth: 'specific',
    domainHints: [
      'amazon.',
      'taobao.com',
      'tmall.com',
      'jd.com',
      'ebay.com',
      'aliexpress.',
      'coupon',
      'rakuten.',
    ],
  },
  {
    id: 'tab_manager',
    keywords: [
      'tab manager',
      'tabs manager',
      'tab management',
      'session manager',
      'tab saver',
      'tabs',
      '标签页管理',
      '标签管理',
      '标签页',
      '会话管理',
      '标签收纳',
    ],
    tags: [
      TAGS.TAB_METADATA,
      TAGS.SESSIONS,
      TAGS.BOOKMARKS,
      TAGS.LOCAL_STORAGE,
      TAGS.UI,
    ],
    hostBreadth: 'none',
  },
  {
    id: 'developer_tools',
    keywords: [
      'developer tools',
      'web developer',
      'devtools',
      'inspect element',
      'debugger',
      '开发者工具',
      '网页调试',
      '前端调试',
      '元素检查',
    ],
    tags: [
      TAGS.DEBUGGER_CONTROL,
      TAGS.SCRIPT_EXECUTION,
      TAGS.WEB_ALL_CONTENT,
      TAGS.TAB_METADATA,
    ],
    hostBreadth: 'broad',
  },
  {
    id: 'search_helper',
    keywords: [
      'search engine',
      'web search',
      'new tab search',
      '搜索',
      '搜索引擎',
      '网页搜索',
      '新标签搜索',
    ],
    tags: [TAGS.TAB_METADATA, TAGS.UI, TAGS.LOCAL_STORAGE],
    hostBreadth: 'specific',
    domainHints: [
      'google.com',
      'bing.com',
      'baidu.com',
      'duckduckgo.com',
      'sogou.com',
    ],
  },
  {
    id: 'color_picker',
    keywords: [
      'color picker',
      'colour picker',
      'eyedropper',
      '取色器',
      '取色',
      '颜色拾取',
      '吸色',
    ],
    tags: [TAGS.USER_GESTURE_SCOPE, TAGS.SCRIPT_EXECUTION, TAGS.UI],
    hostBreadth: 'none',
  },
  {
    id: 'notes_todo',
    keywords: [
      'note',
      'notes',
      'notepad',
      'sticky note',
      'todo',
      'to-do',
      'to do',
      'task',
      'checklist',
      '笔记',
      '便签',
      '记事本',
      '待办',
      '任务管理',
      '清单',
    ],
    tags: [TAGS.LOCAL_STORAGE, TAGS.ALARMS, TAGS.CONTEXT_MENUS, TAGS.UI],
    hostBreadth: 'none',
  },
  {
    id: 'weather_clock',
    keywords: [
      'weather',
      'forecast',
      'clock',
      'world clock',
      'time',
      '天气',
      '天气预报',
      '时钟',
      '世界时钟',
      '时间',
    ],
    tags: [TAGS.GEOLOCATION, TAGS.LOCAL_STORAGE, TAGS.ALARMS, TAGS.UI],
    hostBreadth: 'specific',
    domainHints: ['weather.', 'openweathermap.org', 'timeapi.io', 'wttr.in'],
  },
  {
    id: 'calculator_util',
    keywords: [
      'calculator',
      'calc',
      'unit converter',
      'currency converter',
      '计算器',
      '换算器',
      '单位换算',
      '汇率换算',
    ],
    tags: [TAGS.LOCAL_STORAGE, TAGS.UI],
    hostBreadth: 'none',
  },
]);

/** Code extensions treated as auditable source files. */
export const CODE_EXTENSIONS = Object.freeze([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.html',
  '.htm',
  '.xhtml',
]);

/** Maximum number of purpose profiles that may match before "multi" is set. */
export const MULTI_PURPOSE_MIN_CLUSTERS = 2;
