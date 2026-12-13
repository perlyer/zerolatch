import {
  Cloud,
  Code2,
  CreditCard,
  Gamepad2,
  GitBranch,
  Globe,
  KeyRound,
  Lock,
  Mail,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { memo } from 'react';

/**
 * Strictly local monochrome vector service icon (zero external favicon network requests,
 * zero AI neon gradients). Matches common issuers cleanly with uniform 1.5px stroke.
 */
export const IssuerMonogram = memo(function IssuerMonogram({
  issuer,
  size = 34,
}: {
  issuer: string;
  size?: number;
}) {
  const key = issuer.trim().toLowerCase();

  let Icon = KeyRound;
  if (/github|gitlab|bitbucket|git/.test(key)) Icon = GitBranch;
  else if (/aws|cloudflare|digitalocean|hetzner|vercel|netlify|supabase|heroku|azure|gcp/.test(key))
    Icon = Cloud;
  else if (/google|gmail|proton|fastmail|tuta|yandex|mail/.test(key)) Icon = Mail;
  else if (/steam|epic|nintendo|playstation|xbox|riot|discord|twitch/.test(key)) Icon = Gamepad2;
  else if (/stripe|paypal|wise|revolut|coinbase|kraken|binance|bank/.test(key)) Icon = CreditCard;
  else if (/ssh|linux|tailscale|docker|npm|pypi|sentry|grafana/.test(key)) Icon = Terminal;
  else if (/1password|bitwarden|dashlane|vault|keepass|okta|auth0|authentik/.test(key))
    Icon = Shield;
  else if (/openai|anthropic|claude|jetbrains|linear|figma|notion|slack/.test(key)) Icon = Code2;
  else if (/synology|nas|server|vps|unifi|ubiquiti|home/.test(key)) Icon = Server;
  else if (/apple|microsoft|adobe|meta|facebook|x|twitter|linkedin|reddit/.test(key)) Icon = Globe;
  else if (key.length > 0 && /admin|root|auth|sso/.test(key)) Icon = Lock;

  return (
    <div
      style={{ width: size, height: size }}
      className="flex shrink-0 items-center justify-center rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface-hover)] text-[var(--zl-text-muted)]"
      aria-hidden="true"
    >
      <Icon className="h-4 w-4" strokeWidth={1.5} />
    </div>
  );
});
