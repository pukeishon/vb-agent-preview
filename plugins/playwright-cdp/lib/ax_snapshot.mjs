const INTERACTIVE_ROLES = new Set([
  'link',
  'button',
  'textbox',
  'searchbox',
  'checkbox',
  'radio',
  'combobox',
  'listbox',
  'option',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'switch',
  'tab',
  'slider',
  'spinbutton',
  'treeitem',
  'password',
]);

const FULL_CONTENT_ROLES = new Set([
  'heading',
  'statictext',
  'paragraph',
  'img',
  'image',
  'listitem',
  'cell',
  'gridcell',
  'columnheader',
  'rowheader',
  'table',
  'navigation',
  'main',
  'form',
  'region',
  'article',
  'banner',
  'dialog',
  'alert',
  'status',
]);

const T3_KEYWORDS = [
  'delete',
  'remove',
  'destroy',
  'purchase',
  'checkout',
  'buy',
  'pay',
  'payment',
  'transfer',
  'revoke',
  'grant',
  'publish',
  'send',
  'password',
];

function getAxProp(node, propName) {
  if (!Array.isArray(node?.properties)) return undefined;
  for (const p of node.properties) {
    if (p?.name === propName) return p?.value?.value;
  }
  return undefined;
}

function defaultTierForRole(roleLc) {
  if (roleLc === 'link') return 'T1';
  if (
    roleLc === 'button' ||
    roleLc === 'textbox' ||
    roleLc === 'searchbox' ||
    roleLc === 'checkbox' ||
    roleLc === 'radio' ||
    roleLc === 'combobox' ||
    roleLc === 'listbox' ||
    roleLc === 'menuitem' ||
    roleLc === 'switch' ||
    roleLc === 'password'
  ) {
    return 'T2';
  }
  return 'T0';
}

function containsWord(haystack, needle) {
  let pos = 0;
  while (pos <= haystack.length - needle.length) {
    const idx = haystack.indexOf(needle, pos);
    if (idx === -1) return false;
    const beforeOk = idx === 0 || !/[a-z0-9]/.test(haystack[idx - 1]);
    const afterIdx = idx + needle.length;
    const afterOk = afterIdx === haystack.length || !/[a-z0-9]/.test(haystack[afterIdx]);
    if (beforeOk && afterOk) return true;
    pos = idx + 1;
  }
  return false;
}

function detectT3Signal(name) {
  const lc = String(name || '').toLowerCase();
  for (const kw of T3_KEYWORDS) {
    if (containsWord(lc, kw)) {
      return `heuristic_name_match:${kw}`;
    }
  }
  return null;
}

async function isBackendNodePassword(cdp, backendDOMNodeId) {
  if (!cdp || typeof backendDOMNodeId !== 'number') return false;
  try {
    const desc = await cdp.send('DOM.describeNode', { backendNodeId: backendDOMNodeId });
    const attrs = desc?.node?.attributes;
    if (Array.isArray(attrs)) {
      for (let i = 0; i + 1 < attrs.length; i += 2) {
        if (
          String(attrs[i]).toLowerCase() === 'type' &&
          String(attrs[i + 1]).toLowerCase() === 'password'
        ) {
          return true;
        }
      }
    }
  } catch {
    // Best-effort attribute probe; fail safe via role/name checks below
  }
  return false;
}

export async function buildAxSnapshotNodes({
  axNodes,
  mode = 'interactive',
  maxNodes = 500,
  cdp = null,
}) {
  const safeAx = Array.isArray(axNodes) ? axNodes : [];
  const cap = Number.isInteger(maxNodes) && maxNodes >= 1 ? maxNodes : 500;

  const candidates = [];
  for (const raw of safeAx) {
    if (!raw || raw.ignored) continue;
    const role = typeof raw.role?.value === 'string' ? raw.role.value : '';
    const roleLc = role.toLowerCase();
    if (!roleLc || roleLc === 'none' || roleLc === 'rootwebarea' || roleLc === 'inlinetextbox') {
      continue;
    }

    const name = typeof raw.name?.value === 'string' ? raw.name.value.trim() : '';
    const focusable = Boolean(getAxProp(raw, 'focusable'));
    const editable = Boolean(getAxProp(raw, 'editable'));
    const disabled = Boolean(getAxProp(raw, 'disabled'));
    const checkedRaw = getAxProp(raw, 'checked');
    const checked =
      checkedRaw === true || checkedRaw === 'true'
        ? true
        : checkedRaw === false || checkedRaw === 'false'
          ? false
          : null;
    const urlProp = getAxProp(raw, 'url');
    const href = typeof urlProp === 'string' && urlProp.trim() ? urlProp.trim() : null;

    const isInteractive = INTERACTIVE_ROLES.has(roleLc) || focusable || editable;

    if (mode === 'interactive') {
      if (!isInteractive) continue;
      if (roleLc === 'generic' && !name && !editable) continue;
    } else {
      if (!isInteractive) {
        if (!FULL_CONTENT_ROLES.has(roleLc)) continue;
        if (!name && typeof raw.value?.value !== 'string') continue;
      }
    }

    candidates.push({
      raw,
      role,
      roleLc,
      name,
      isInteractive,
      disabled,
      checked,
      href,
      backendDOMNodeId: typeof raw.backendDOMNodeId === 'number' ? raw.backendDOMNodeId : null,
    });
  }

  const truncated = candidates.length > cap;
  const kept = candidates.slice(0, cap);

  const nodes = [];
  const refMap = new Map();

  for (let i = 0; i < kept.length; i++) {
    const item = kept[i];
    const ref = `@e${i + 1}`;
    const nameLc = item.name.toLowerCase();
    let isPassword =
      item.roleLc === 'password' ||
      (item.roleLc === 'textbox' && nameLc.includes('password'));
    if (!isPassword && (item.roleLc === 'textbox' || item.roleLc === 'searchbox')) {
      isPassword = await isBackendNodePassword(cdp, item.backendDOMNodeId);
    }

    let valueRedacted = null;
    if (isPassword) {
      valueRedacted = '[REDACTED]';
    } else if (typeof item.raw.value?.value === 'string') {
      valueRedacted = item.raw.value.value;
    }

    const t3Signal = item.isInteractive ? detectT3Signal(item.name) : null;
    const inferredTier = t3Signal ? 'T3' : defaultTierForRole(item.roleLc);

    nodes.push({
      ref,
      role: item.role,
      name: item.name,
      value_redacted: valueRedacted,
      is_password: isPassword,
      interactive: item.isInteractive,
      disabled: item.disabled,
      checked: item.checked,
      href: item.href,
      inferred_tier: inferredTier,
      t3_signal: t3Signal,
    });

    refMap.set(ref, {
      backendDOMNodeId: item.backendDOMNodeId,
      role: item.role,
      name: item.name,
      isPassword,
    });
  }

  return { nodes, truncated, refMap };
}
