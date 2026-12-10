// Config keys whose values are credentials: never shown, even if the API
// returns them (the backend masks them too).
const SECRET_CONFIG_KEYS = new Set([
  'secret',
  'password',
  'smtp_password',
  'token',
  'api_key',
  'auth_token',
  'headers',
  'webhook_url', // a Slack/Teams/Discord webhook URL is itself the credential
  'topic', // anyone who knows an ntfy topic can read it
  'user_key',
  'app_token',
  'access_token',
]);

export const MASK = '••••••';

/**
 * Summarise an alert's config for display without leaking credentials:
 * secret keys are masked and generic webhook URLs are reduced to their
 * origin (paths and query strings often carry tokens).
 */
export function describeAlertConfig(
  config: Record<string, unknown> | null | undefined
): Array<[key: string, value: string]> {
  if (!config) return [];
  return Object.entries(config).map(([key, value]): [string, string] => {
    if (SECRET_CONFIG_KEYS.has(key)) return [key, MASK];
    if (key === 'url' && typeof value === 'string') {
      try {
        return [key, `${new URL(value).origin}/…`];
      } catch {
        return [key, MASK];
      }
    }
    return [key, typeof value === 'string' ? value : JSON.stringify(value)];
  });
}
