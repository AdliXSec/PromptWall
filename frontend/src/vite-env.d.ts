/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_BASE_URL?: string;
}

interface Window {
  /** Address of the API, from /config.js. Empty = same origin. */
  __PROMPTWALL_API__?: string;
}
