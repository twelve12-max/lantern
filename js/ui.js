// Small DOM, formatting, toast, clipboard, and confirm-dialog helpers.

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const SVG_NS = 'http://www.w3.org/2000/svg';

export function icon(name, className = 'icon') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

export function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key === 'on') {
      for (const [event, handler] of Object.entries(value)) node.addEventListener(event, handler);
    } else if (key === 'attrs') {
      for (const [attr, attrValue] of Object.entries(value)) {
        if (attrValue !== null && attrValue !== undefined && attrValue !== false) node.setAttribute(attr, attrValue === true ? '' : String(attrValue));
      }
    } else if (key === 'hidden') node.hidden = Boolean(value);
    else if (key === 'disabled') node.disabled = Boolean(value);
    else if (key in node) {
      try { node[key] = value; } catch { node.setAttribute(key, String(value)); }
    } else {
      node.setAttribute(key, value === true ? '' : String(value));
    }
  }
  const append = (child) => {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) child.forEach(append);
    else if (child instanceof Node) node.append(child);
    else node.append(document.createTextNode(String(child)));
  };
  children.forEach(append);
  return node;
}

export function initials(username) {
  const clean = String(username || '?').trim();
  if (!clean) return '?';
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return clean.slice(0, 2).toUpperCase();
}

export function avatarColor(username) {
  const text = String(username || '').toLowerCase();
  let hash = 0;
  for (let i = 0; i < text.length; i += 1) hash = (hash * 31 + text.charCodeAt(i)) >>> 0;
  return `av-${hash % 8}`;
}

export function setAvatar(element, username) {
  if (!element) return;
  element.className = `avatar ${avatarColor(username)}`;
  element.textContent = initials(username);
}

export function shortFingerprint(fingerprint, groups = 3) {
  if (!fingerprint) return '';
  const parts = String(fingerprint).split(' ').filter(Boolean);
  return parts.length <= groups ? parts.join(' ') : `${parts.slice(0, groups).join(' ')} …`;
}

export function previewText(text, max = 90) {
  const clean = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 1)}…`;
}

const timeFormat = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const weekdayFormat = new Intl.DateTimeFormat(undefined, { weekday: 'short' });
const dateFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const fullDateFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
const dayFormat = new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric' });
const dayYearFormat = new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });

function startOfDay(ts) {
  const d = new Date(ts);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

export function isSameDay(a, b) {
  return startOfDay(a) === startOfDay(b);
}

export function formatTime(ts) {
  return timeFormat.format(new Date(ts));
}

export function formatSidebarTime(ts) {
  if (!ts) return '';
  const now = new Date();
  const dayDiff = Math.round((startOfDay(now.getTime()) - startOfDay(ts)) / 86_400_000);
  if (dayDiff <= 0) return timeFormat.format(new Date(ts));
  if (dayDiff === 1) return 'Yesterday';
  if (dayDiff < 7) return weekdayFormat.format(new Date(ts));
  if (new Date(ts).getFullYear() === now.getFullYear()) return dateFormat.format(new Date(ts));
  return fullDateFormat.format(new Date(ts));
}

export function formatDayLabel(ts) {
  const now = new Date();
  const dayDiff = Math.round((startOfDay(now.getTime()) - startOfDay(ts)) / 86_400_000);
  if (dayDiff === 0) return 'Today';
  if (dayDiff === 1) return 'Yesterday';
  if (new Date(ts).getFullYear() === now.getFullYear()) return dayFormat.format(new Date(ts));
  return dayYearFormat.format(new Date(ts));
}

export function formatFullDate(ts) {
  const d = new Date(ts);
  return `${fullDateFormat.format(d)} at ${timeFormat.format(d)}`;
}

let toastCounter = 0;
export function toast(message, type = 'info', timeout = 4200) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const iconName = type === 'error' ? 'alert' : type === 'success' ? 'check-circle' : 'info';
  const node = h('div', { class: 'toast', dataset: { type }, attrs: { role: type === 'error' ? 'alert' : 'status' } },
    icon(iconName, 'icon toast-icon'),
    h('span', { class: 'toast-text', text: String(message) }),
  );
  host.append(node);
  while (host.children.length > 4) host.firstElementChild.remove();
  const id = ++toastCounter;
  node.dataset.toastId = String(id);
  const remove = () => {
    if (!node.isConnected) return;
    node.classList.add('leaving');
    setTimeout(() => node.remove(), 180);
  };
  setTimeout(remove, Math.max(1800, timeout));
}

export async function copyToClipboard(text) {
  const value = String(text ?? '');
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Fall back to a hidden textarea below.
  }
  try {
    const area = document.createElement('textarea');
    area.value = value;
    area.setAttribute('readonly', '');
    area.className = 'clipboard-helper';
    document.body.append(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

/** Promise-based wrapper around the shared <dialog id="confirm-dialog">. */
export function confirmDialog({ title, message, confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false }) {
  return new Promise((resolve) => {
    const dialog = document.getElementById('confirm-dialog');
    if (!dialog) { resolve(false); return; }
    $('#confirm-title', dialog).textContent = title;
    $('#confirm-message', dialog).textContent = message;
    const confirmButton = $('#confirm-ok', dialog);
    const cancelButton = $('#confirm-cancel', dialog);
    confirmButton.textContent = confirmLabel;
    cancelButton.textContent = cancelLabel;
    confirmButton.classList.toggle('btn-danger', danger);
    confirmButton.classList.toggle('btn-primary', !danger);
    dialog.returnValue = 'cancel';
    const onClose = () => {
      dialog.removeEventListener('close', onClose);
      resolve(dialog.returnValue === 'confirm');
    };
    dialog.addEventListener('close', onClose);
    dialog.showModal();
    cancelButton.focus();
  });
}

export function setButtonBusy(button, busy, busyText = null) {
  if (!button) return;
  if (busy) {
    if (!button.dataset.idleHtml) button.dataset.idleHtml = button.innerHTML;
    button.disabled = true;
    button.classList.add('is-busy');
    button.setAttribute('aria-busy', 'true');
    if (busyText) button.textContent = busyText;
  } else {
    button.disabled = false;
    button.classList.remove('is-busy');
    button.removeAttribute('aria-busy');
    if (button.dataset.idleHtml) {
      button.innerHTML = button.dataset.idleHtml;
      delete button.dataset.idleHtml;
    }
  }
}
