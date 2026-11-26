import type { AccountRecord } from '../types';
import { buildAccountRecord, rankAccounts } from '../security/riskEngine';
import { normalizeServiceLocation } from '../security/csvParser';

interface DemoSeed {
  name: string;
  url: string;
  username: string;
  password: string;
  notes?: string;
}

const DEMO_SEEDS: DemoSeed[] = [
  {
    name: 'Google',
    url: 'https://accounts.google.com',
    username: 'alex.mercer.demo@example.test',
    password: 'Summer2021!',
    notes: 'Primary personal email (synthetic demo)',
  },
  {
    name: 'Chase Mobile',
    url: 'android://demoSigHash99==@com.chase.sig.android/',
    username: 'alexmercer_demo',
    password: 'Summer2021!',
    notes: 'Android app login imported from Pixel',
  },
  {
    name: 'Coinbase',
    url: 'https://www.coinbase.com',
    username: 'alex.mercer.demo@example.test',
    password: 'crypto1234',
  },
  {
    name: 'Fidelity',
    url: 'https://digital.fidelity.com',
    username: 'amercer_invest',
    password: 'password123',
  },
  {
    name: 'PayPal',
    url: 'https://www.paypal.com',
    username: 'alex.mercer.demo@example.test',
    password: 'Summer2021!',
  },
  {
    name: 'GitHub',
    url: 'https://github.com',
    username: 'amercer-dev',
    password: 'crypto1234',
  },
  {
    name: 'Amazon',
    url: 'https://www.amazon.com',
    username: 'alex.mercer.demo@example.test',
    password: 'Summer2021!',
  },
  {
    name: 'Venmo',
    url: 'android://demoVenmoSig==@com.venmo/',
    username: '@alex-mercer-demo',
    password: 'qwerty2022',
  },
  {
    name: 'LinkedIn',
    url: 'https://www.linkedin.com',
    username: 'alex.mercer.demo@example.test',
    password: 'Welcome123',
  },
  {
    name: 'Spotify',
    url: 'https://accounts.spotify.com',
    username: 'alex.mercer.demo@example.test',
    password: 'musiclover99',
  },
];

export function createDemoAccounts(): AccountRecord[] {
  const records = DEMO_SEEDS.map((seed, index) => {
    const loc = normalizeServiceLocation(seed.url, seed.name);
    return buildAccountRecord({
      id: `demo_${index + 1}`,
      serviceName: loc.serviceName,
      domain: loc.domain,
      rawUrl: seed.url,
      androidPackage: loc.androidPackage,
      username: seed.username,
      password: seed.password,
      notes: seed.notes,
      source: 'demo',
    });
  });

  return rankAccounts(records);
}
