/** Loads Cloudflare Turnstile on demand (only when the user asks for an AI explanation). */
interface TurnstileApi {
  render(el: HTMLElement, opts: Record<string, unknown>): string;
  remove(id: string): void;
}
declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

let loading: Promise<TurnstileApi> | null = null;

function load(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile);
  if (!loading) {
    loading = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      s.async = true;
      s.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error('turnstile')));
      s.onerror = () => {
        loading = null;
        reject(new Error('turnstile'));
      };
      document.head.appendChild(s);
    });
  }
  return loading;
}

/** Renders the widget into `box` and resolves with a token. */
export async function getTurnstileToken(box: HTMLElement, siteKey: string): Promise<string> {
  const api = await load();
  return new Promise((resolve, reject) => {
    const id = api.render(box, {
      sitekey: siteKey,
      action: 'explain',
      appearance: 'interaction-only',
      callback: (token: string) => {
        resolve(token);
        setTimeout(() => api.remove(id), 0);
      },
      'error-callback': () => reject(new Error('turnstile')),
      'expired-callback': () => reject(new Error('turnstile')),
    });
  });
}
