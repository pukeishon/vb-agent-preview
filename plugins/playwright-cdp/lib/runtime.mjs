import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  PINNED_PLAYWRIGHT_CORE_VERSION,
  PINNED_CHROMIUM_REVISION,
  PINNED_BROWSER_VERSION,
} from './capabilities.mjs';

function resolvePlaywrightBrowsersRoot(playwrightPkgDir) {
  const envPath = process.env.PLAYWRIGHT_BROWSERS_PATH;
  if (envPath === '0') {
    return path.join(playwrightPkgDir, '.local-browsers');
  }
  if (envPath && envPath.trim()) {
    return path.resolve(envPath.trim());
  }
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'ms-playwright');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright');
  }
  const xdg = process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache');
  return path.join(xdg, 'ms-playwright');
}

function headlessShellRelativeExecutable() {
  if (process.platform === 'win32') {
    return path.join('chrome-headless-shell-win64', 'chrome-headless-shell.exe');
  }
  if (process.platform === 'darwin') {
    const archDir =
      process.arch === 'arm64' ? 'chrome-headless-shell-mac-arm64' : 'chrome-headless-shell-mac-x64';
    return path.join(archDir, 'chrome-headless-shell');
  }
  const archDir =
    process.arch === 'arm64' ? 'chrome-headless-shell-linux-arm64' : 'chrome-headless-shell-linux64';
  return path.join(archDir, 'chrome-headless-shell');
}

export function createPlaywrightRuntime() {
  const localRequire = createRequire(import.meta.url);
  let loadedPlaywright = null;

  function verifyInstalled({ requireBinary = true } = {}) {
    let pkgJsonPath;
    try {
      pkgJsonPath = localRequire.resolve('playwright-core/package.json');
    } catch {
      return {
        ok: false,
        error: `pinned playwright-core@${PINNED_PLAYWRIGHT_CORE_VERSION} is not installed locally in plugin node_modules; run offline install per README.md`,
      };
    }

    const pkgDir = path.dirname(pkgJsonPath);
    let pkgJson;
    try {
      pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
    } catch (e) {
      return { ok: false, error: `failed to read playwright-core/package.json: ${e.message}` };
    }

    if (pkgJson.version !== PINNED_PLAYWRIGHT_CORE_VERSION) {
      return {
        ok: false,
        error: `playwright-core version mismatch: expected ${PINNED_PLAYWRIGHT_CORE_VERSION}, found ${pkgJson.version}`,
      };
    }

    const browsersJsonPath = path.join(pkgDir, 'browsers.json');
    if (!fs.existsSync(browsersJsonPath)) {
      return { ok: false, error: 'playwright-core/browsers.json missing' };
    }
    let browsersJson;
    try {
      browsersJson = JSON.parse(fs.readFileSync(browsersJsonPath, 'utf8'));
    } catch (e) {
      return { ok: false, error: `failed to parse playwright-core/browsers.json: ${e.message}` };
    }
    const hsEntry = Array.isArray(browsersJson.browsers)
      ? browsersJson.browsers.find((b) => b.name === 'chromium-headless-shell')
      : null;
    if (
      !hsEntry ||
      String(hsEntry.revision) !== PINNED_CHROMIUM_REVISION ||
      String(hsEntry.browserVersion) !== PINNED_BROWSER_VERSION
    ) {
      return {
        ok: false,
        error: `chromium-headless-shell pin mismatch: expected revision ${PINNED_CHROMIUM_REVISION} (${PINNED_BROWSER_VERSION}), found ${hsEntry?.revision}/${hsEntry?.browserVersion}`,
      };
    }

    const browsersRoot = resolvePlaywrightBrowsersRoot(pkgDir);
    const hsDir = path.join(browsersRoot, `chromium_headless_shell-${PINNED_CHROMIUM_REVISION}`);
    const hsExe = path.join(hsDir, headlessShellRelativeExecutable());
    if (requireBinary && !fs.existsSync(hsExe)) {
      return {
        ok: false,
        error: `pinned Chromium headless-shell binary missing at ${hsExe} (no auto-download or Chrome/Edge fallback permitted)`,
      };
    }

    return {
      ok: true,
      version: pkgJson.version,
      browserVersion: PINNED_BROWSER_VERSION,
      executablePath: fs.existsSync(hsExe) ? hsExe : null,
    };
  }

  async function launchPersistentContext(userDataDir, options) {
    const check = verifyInstalled({ requireBinary: true });
    if (!check.ok) {
      throw new Error(check.error);
    }
    if (!loadedPlaywright) {
      loadedPlaywright = localRequire('playwright-core');
    }
    const { chromium } = loadedPlaywright;
    // Never set channel to system chrome/msedge; always use Playwright-owned headless shell.
    return chromium.launchPersistentContext(userDataDir, {
      ...options,
      headless: true,
      executablePath: check.executablePath,
    });
  }

  async function connectOverCDP(endpointURL, options = {}) {
    const check = verifyInstalled({ requireBinary: false });
    if (!check.ok) {
      throw new Error(check.error);
    }
    if (!loadedPlaywright) {
      loadedPlaywright = localRequire('playwright-core');
    }
    const { chromium } = loadedPlaywright;
    return chromium.connectOverCDP(endpointURL, options);
  }

  return {
    verifyInstalled,
    launchPersistentContext,
    connectOverCDP,
  };
}
