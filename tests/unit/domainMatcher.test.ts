import { describe, expect, it } from 'vitest';
import {
  doesEntryMatchPage,
  extractEtldPlusOne,
  isDomainMatch,
  isLocalDevelopmentHost,
  normalizeDomainEntry,
  suggestDomainsForIssuer,
} from '../../src/core/autofill/domainMatcher';

describe('Anti-phishing eTLD+1 domainMatcher', () => {
  it('matches exact eTLD+1 and valid subdomains', () => {
    expect(extractEtldPlusOne('https://gist.github.com/login')).toBe('github.com');
    expect(isDomainMatch('https://github.com/sessions/two-factor', ['github.com'])).toBe(true);
    expect(isDomainMatch('https://gist.github.com/login', ['github.com'])).toBe(true);
  });

  it('strictly rejects phishing lookalike domains', () => {
    expect(isDomainMatch('https://github.com.evil.org/login', ['github.com'])).toBe(false);
    expect(isDomainMatch('https://mygithub.com/login', ['github.com'])).toBe(false);
    expect(isDomainMatch('https://github-security.net/otp', ['github.com'])).toBe(false);
  });

  it('rejects insecure HTTP origins except localhost/127.0.0.1', () => {
    expect(isDomainMatch('http://github.com/login', ['github.com'])).toBe(false);
    expect(isDomainMatch('http://localhost:9000/if/flow/default/', ['localhost'])).toBe(true);
    expect(isDomainMatch('http://127.0.0.1:8080/mfa', ['127.0.0.1'])).toBe(true);
  });

  it('suggests canonical domains for known issuers offline', () => {
    expect(suggestDomainsForIssuer('GitHub')).toContain('github.com');
    expect(suggestDomainsForIssuer('Cloudflare')).toContain('cloudflare.com');
    expect(suggestDomainsForIssuer('vault.company.com')).toContain('company.com');
    expect(suggestDomainsForIssuer('Аэза')).toContain('aeza.net');
  });

  it('matches brand SLD safely (e.g. my.aeza.net) while rejecting phishing lookalikes', () => {
    expect(
      doesEntryMatchPage('https://my.aeza.net/auth/login', {
        issuer: 'Aeza',
        allowedDomains: [],
      }),
    ).toBe(true);
    expect(
      doesEntryMatchPage('https://my.aeza.net/auth/login', {
        issuer: 'Аэза',
        allowedDomains: [],
      }),
    ).toBe(true);
    expect(
      doesEntryMatchPage('https://my.fastpanel.direct/login', {
        issuer: 'FastPanel',
        allowedDomains: [],
      }),
    ).toBe(true);
    expect(
      doesEntryMatchPage('https://aeza.net.evil.org/auth/login', {
        issuer: 'Aeza',
        allowedDomains: [],
      }),
    ).toBe(false);
    expect(
      doesEntryMatchPage('https://myaeza.net/auth/login', {
        issuer: 'Aeza',
        allowedDomains: [],
      }),
    ).toBe(false);
    expect(
      doesEntryMatchPage('https://aeza-login.net/auth/login', {
        issuer: 'Aeza',
        allowedDomains: [],
      }),
    ).toBe(false);
  });

  it('matches non-email domain tokens inside accountName while rejecting email domains and phishing hosts', () => {
    expect(
      doesEntryMatchPage('https://www.okx.com/en-eu/account/login', {
        issuer: 'Unknown Service',
        accountName: 'okx.com-9301773888',
        allowedDomains: [],
      }),
    ).toBe(true);

    expect(
      doesEntryMatchPage('https://okx.com.evil.org/login', {
        issuer: 'Unknown Service',
        accountName: 'okx.com-9301773888',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://gmail.com', {
        issuer: 'Unknown Service',
        accountName: 'perlyer@gmail.com',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://google.com', {
        issuer: 'Unknown Service',
        accountName: 'perlyer@gmail.com',
        allowedDomains: [],
      }),
    ).toBe(false);
  });

  it('prevents phishing SLD fallback when known issuer has suggested domains (e.g. github.xyz)', () => {
    expect(
      doesEntryMatchPage('https://github.xyz/login', {
        issuer: 'GitHub',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://github.com/sessions/two-factor', {
        issuer: 'GitHub',
        allowedDomains: [],
      }),
    ).toBe(true);
  });

  it('never falls back to SLD when issuer or accountName contains dots (e.g. vault.company.com vs vault.xyz)', () => {
    expect(
      doesEntryMatchPage('https://vault.xyz/login', {
        issuer: 'vault.company.com',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://vault.xyz/login', {
        issuer: 'vault.company.com (prod)',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://vault.xyz/login', {
        issuer: 'Unknown Service',
        accountName: 'vault.company.com',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://vault.xyz/login', {
        issuer: 'Unknown Service',
        accountName: 'vault.internal.corp',
        allowedDomains: [],
      }),
    ).toBe(false);

    expect(
      doesEntryMatchPage('https://okx.xyz/login', {
        issuer: 'Unknown Service',
        accountName: 'okx.com-9301773888',
        allowedDomains: [],
      }),
    ).toBe(false);
  });

  it('matches delimiter boundaries in suggestDomainsForIssuer and includes critical auth domains', () => {
    expect(suggestDomainsForIssuer('GitHub-Enterprise')).toContain('github.com');
    expect(suggestDomainsForIssuer('GitHub_Prod')).toContain('github.com');
    expect(suggestDomainsForIssuer('GitHub.com')).toContain('github.com');
    expect(suggestDomainsForIssuer('GitHubish')).not.toContain('github.com');

    expect(suggestDomainsForIssuer('Microsoft')).toContain('microsoftonline.com');
    expect(suggestDomainsForIssuer('AWS')).toContain('awsapps.com');
    expect(suggestDomainsForIssuer('Amazon Web Services')).toContain('awsapps.com');
    expect(suggestDomainsForIssuer('Hetzner')).toContain('hetzner.de');
    expect(suggestDomainsForIssuer('Binance')).toEqual(
      expect.arrayContaining(['binance.com', 'binance.us', 'binance.tr']),
    );
    expect(suggestDomainsForIssuer('Bybit')).toEqual(
      expect.arrayContaining(['bybit.com', 'bybitglobal.com', 'bybit.eu', 'bybit.nl']),
    );
    expect(suggestDomainsForIssuer('OKX')).toEqual(
      expect.arrayContaining(['okx.com', 'okx.tr', 'okx.cab']),
    );
    expect(suggestDomainsForIssuer('Yandex')).toEqual(
      expect.arrayContaining(['yandex.ru', 'ya.ru', 'yandex.kz', 'yandex.by']),
    );
    expect(suggestDomainsForIssuer('Amazon')).toEqual(
      expect.arrayContaining(['amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.co.jp']),
    );
    expect(suggestDomainsForIssuer('eBay')).toEqual(
      expect.arrayContaining(['ebay.co.uk', 'ebay.de']),
    );
  });

  it('handles IPv6 localhost (::1 and [::1]) consistently', () => {
    expect(isLocalDevelopmentHost('::1')).toBe(true);
    expect(isLocalDevelopmentHost('[::1]')).toBe(true);
    expect(extractEtldPlusOne('http://[::1]:8080/mfa')).toBe('::1');
    expect(normalizeDomainEntry('[::1]')).toBe('::1');
    expect(normalizeDomainEntry('::1')).toBe('::1');
    expect(isDomainMatch('http://[::1]:8080/mfa', ['::1'])).toBe(true);
    expect(isDomainMatch('http://[::1]:8080/mfa', ['[::1]'])).toBe(true);
  });

  it('ignores non-ASCII email addresses in accountName so email domains never false-match', () => {
    expect(
      doesEntryMatchPage('https://yandex.ru/auth', {
        issuer: 'Unknown Service',
        accountName: 'иван@yandex.ru',
        allowedDomains: [],
      }),
    ).toBe(false);
    expect(
      doesEntryMatchPage('https://passport.yandex.ru/auth', {
        issuer: 'Unknown Service',
        accountName: '(иван@yandex.ru)',
        allowedDomains: [],
      }),
    ).toBe(false);
  });
});
