export interface MitreInfo {
  id: string[];
  tactic: string[];
  technique: string[];
}

interface MitreRuleEntry {
  id: string;
  tactic: string;
  technique: string;
}

const SURICATA_SID_MITRE: Record<number, MitreRuleEntry> = {
  1000001: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000002: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000003: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000004: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000005: {
    id: 'T1110',
    tactic: 'Credential Access',
    technique: 'Brute Force',
  },
  1000006: {
    id: 'T1595.002',
    tactic: 'Reconnaissance',
    technique: 'Vulnerability Scanning',
  },
  1000007: {
    id: 'T1190',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application',
  },
  1000008: {
    id: 'T1498',
    tactic: 'Impact',
    technique: 'Network Denial of Service',
  },
  1000009: {
    id: 'T1595.002',
    tactic: 'Reconnaissance',
    technique: 'Vulnerability Scanning',
  },
  1000010: {
    id: 'T1595.002',
    tactic: 'Reconnaissance',
    technique: 'Vulnerability Scanning',
  },
  1000011: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000012: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000013: {
    id: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
  },
  1000014: {
    id: 'T1498',
    tactic: 'Impact',
    technique: 'Network Denial of Service',
  },
};

const PATTERN_MITRE: Array<{ regex: RegExp; entry: MitreRuleEntry }> = [
  {
    regex: /sql injection|sqli|xss|web attack|exploit public/i,
    entry: {
      id: 'T1190',
      tactic: 'Initial Access',
      technique: 'Exploit Public-Facing Application',
    },
  },
  {
    regex: /brute[- ]?force|authentication_failed|multiple failed/i,
    entry: {
      id: 'T1110',
      tactic: 'Credential Access',
      technique: 'Brute Force',
    },
  },
  {
    regex: /nikto|sqlmap|scanner user-agent|vulnerability scan/i,
    entry: {
      id: 'T1595.002',
      tactic: 'Reconnaissance',
      technique: 'Vulnerability Scanning',
    },
  },
  {
    regex: /port scan|syn scan|null scan|fin scan|xmas scan|nmap/i,
    entry: {
      id: 'T1046',
      tactic: 'Discovery',
      technique: 'Network Service Discovery',
    },
  },
  {
    regex: /icmp flood|ddos|\bdos\b|syn flood/i,
    entry: {
      id: 'T1498',
      tactic: 'Impact',
      technique: 'Network Denial of Service',
    },
  },
  {
    regex: /ransomware/i,
    entry: {
      id: 'T1486',
      tactic: 'Impact',
      technique: 'Data Encrypted for Impact',
    },
  },
  {
    regex: /phishing/i,
    entry: {
      id: 'T1566',
      tactic: 'Initial Access',
      technique: 'Phishing',
    },
  },
  {
    regex: /malware|trojan/i,
    entry: {
      id: 'T1059',
      tactic: 'Execution',
      technique: 'Command and Scripting Interpreter',
    },
  },
  {
    regex: /exfiltration/i,
    entry: {
      id: 'T1041',
      tactic: 'Exfiltration',
      technique: 'Exfiltration Over C2 Channel',
    },
  },
  {
    regex: /lateral movement/i,
    entry: {
      id: 'T1021',
      tactic: 'Lateral Movement',
      technique: 'Remote Services',
    },
  },
];

export const MITRE_ID_TACTIC: Record<string, string> = {
  T1046: 'Discovery',
  T1110: 'Credential Access',
  'T1110.001': 'Credential Access',
  'T1595.002': 'Reconnaissance',
  T1595: 'Reconnaissance',
  T1190: 'Initial Access',
  T1498: 'Impact',
  T1486: 'Impact',
  T1566: 'Initial Access',
  T1059: 'Execution',
  T1041: 'Exfiltration',
  T1021: 'Lateral Movement',
  'T1021.004': 'Lateral Movement',
  'T1548.003': 'Privilege Escalation',
  T1068: 'Privilege Escalation',
  T1053: 'Persistence',
  T1071: 'Command and Control',
  T1078: 'Defense Evasion',
};

function toStringArray(value: unknown): string[] {
  if (!value) return [];
  const arr = Array.isArray(value) ? value : [value];
  return Array.from(
    new Set(arr.map((item) => String(item).trim()).filter(Boolean)),
  );
}

/**
 * Resolve MITRE ATT&CK metadata for an alert, preferring Wazuh-native `rule.mitre`
 * and falling back to Suricata SID or rule description/group patterns.
 */
export function resolveAlertMitre(alert: any): MitreInfo | undefined {
  const native = alert?.rule?.mitre;
  if (native) {
    const id = toStringArray(native.id);
    const tactic = toStringArray(native.tactic || native.tactics);
    const technique = toStringArray(native.technique || native.techniques);
    if (id.length > 0 || tactic.length > 0 || technique.length > 0) {
      return { id, tactic, technique };
    }
  }

  const sid = Number(alert?.data?.alert?.signature_id);
  if (sid && SURICATA_SID_MITRE[sid]) {
    const match = SURICATA_SID_MITRE[sid];
    return {
      id: [match.id],
      tactic: [match.tactic],
      technique: [match.technique],
    };
  }

  const signature = alert?.data?.alert?.signature || '';
  const description = alert?.rule?.description || '';
  const groups = Array.isArray(alert?.rule?.groups)
    ? alert.rule.groups.join(' ')
    : '';
  const text = `${signature} ${description} ${groups}`;

  for (const { regex, entry } of PATTERN_MITRE) {
    if (regex.test(text)) {
      return {
        id: [entry.id],
        tactic: [entry.tactic],
        technique: [entry.technique],
      };
    }
  }

  return undefined;
}

export function formatMitreLabels(mitre?: MitreInfo): string[] {
  if (!mitre || mitre.id.length === 0) return [];
  return mitre.id.map((id, idx) => {
    const name = mitre.technique[idx] || mitre.technique[0];
    return name ? `${id} - ${name}` : id;
  });
}
