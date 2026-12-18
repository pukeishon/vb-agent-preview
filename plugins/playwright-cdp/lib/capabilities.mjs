export const PROTOCOL_VERSION = '1';
export const PINNED_PLAYWRIGHT_CORE_VERSION = '1.63.0';
export const PINNED_CHROMIUM_REVISION = '1243';
export const PINNED_BROWSER_VERSION = '153.0.8010.12';

export const ADAPTER_CAPABILITIES = Object.freeze({
  engine: 'chromium',
  supports_request_interception: true,
  interception_scope: Object.freeze([
    'document',
    'redirect',
    'subresource',
    'xhr_fetch',
    'form_post',
    'websocket_handshake',
  ]),
  supports_network_telemetry: true,
  supports_download_control: true,
  supports_ax_snapshot: true,
  supports_screenshot: true,
  supports_js_eval: true,
  supports_owned_launch: true,
  supports_attach_cdp: true,
  supports_isolated_profiles: true,
});
