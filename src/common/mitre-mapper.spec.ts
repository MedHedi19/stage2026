import { formatMitreLabels, resolveAlertMitre } from './mitre-mapper';

describe('mitre-mapper', () => {
  it('preserves native Wazuh rule.mitre metadata when present', () => {
    const mitre = resolveAlertMitre({
      rule: {
        id: '5402',
        description: 'Successful sudo to ROOT executed.',
        mitre: {
          id: ['T1548.003'],
          tactic: ['Privilege Escalation', 'Defense Evasion'],
          technique: ['Sudo and Sudo Caching'],
        },
      },
    });

    expect(mitre).toEqual({
      id: ['T1548.003'],
      tactic: ['Privilege Escalation', 'Defense Evasion'],
      technique: ['Sudo and Sudo Caching'],
    });
    expect(formatMitreLabels(mitre)).toEqual([
      'T1548.003 - Sudo and Sudo Caching',
    ]);
  });

  it('maps custom Suricata SIDs accurately when rule.mitre is absent', () => {
    expect(
      resolveAlertMitre({
        rule: { id: '86601', description: 'Suricata: Alert - SYN scan' },
        data: { alert: { signature_id: '1000001' } },
      }),
    ).toEqual({
      id: ['T1046'],
      tactic: ['Discovery'],
      technique: ['Network Service Discovery'],
    });

    expect(
      resolveAlertMitre({
        rule: { id: '86601', description: 'Suricata: Alert - SQLi' },
        data: { alert: { signature_id: '1000007' } },
      }),
    ).toEqual({
      id: ['T1190'],
      tactic: ['Initial Access'],
      technique: ['Exploit Public-Facing Application'],
    });

    expect(
      resolveAlertMitre({
        rule: { id: '86601', description: 'Suricata: Alert - sqlmap' },
        data: { alert: { signature_id: '1000010' } },
      }),
    ).toEqual({
      id: ['T1595.002'],
      tactic: ['Reconnaissance'],
      technique: ['Vulnerability Scanning'],
    });
  });

  it('returns undefined for benign/unmapped rules instead of fabricating techniques', () => {
    expect(
      resolveAlertMitre({
        rule: { id: '5501', description: 'PAM: Login session opened.' },
      }),
    ).toBeUndefined();
  });
});
