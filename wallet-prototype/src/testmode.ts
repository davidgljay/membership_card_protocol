// Test mode: the prototype runs inside the UX test harness (ux.membershipcard.io) when opened with ?test=1.
// It starts on the text message, hides the screen index, fills a phone's screen, and tells the harness
// which screen is showing so session replays are labeled.
const w: any = typeof window !== 'undefined' ? window : undefined;

export const TEST = !!w && /[?&]test=1\b/.test(w.location?.search || '');
// Fill the screen when the viewport is phone-sized (the harness shows a phone frame on larger screens).
const outerWidth = (() => { try { return w.parent.innerWidth; } catch { return w?.innerWidth ?? 0; } })();
export const FULL = TEST && !!w && outerWidth < 600;

export function emit(type: string, data: Record<string, unknown> = {}) {
  if (!TEST || !w || w.parent === w) return;
  try { w.parent.postMessage({ source: 'wallet-prototype', type, ...data, t: Date.now() }, w.location.origin); } catch {}
}

// Small shared state for the stand-in partner site.
export const session = { loggedIn: false };
