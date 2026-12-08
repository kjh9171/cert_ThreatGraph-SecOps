/**
 * 이기종 로그에서 네트워크 5-tuple에 가까운 정보를 추출한다.
 *
 * 고정 자산 카탈로그 대신 로그 본문의 src/dst/port/host 필드를 사용해
 * 공격자(출발지)와 공격 대상(목적지 자산)을 도출하기 위한 공용 파서다.
 */

export interface NetworkTuple {
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  hostname: string;
}

const OCTET = '(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)';
const IPV4 = `${OCTET}(?:\\.${OCTET}){3}`;
const IPV4_RE = new RegExp(`\\b${IPV4}\\b`, 'g');
const IPV4_ONE_RE = new RegExp(`\\b${IPV4}\\b`);

const SRC_KEYS = [
  'src_ip', 'source_ip', 'sourceip', 'src', 'saddr', 'client_ip', 'clientip',
  'c_ip', 'remote_addr', 'remote_ip',
];
const DST_KEYS = [
  'dst_ip', 'destination_ip', 'destinationip', 'dst', 'daddr', 'server_ip',
  'serverip', 's_ip', 'host_ip', 'target_ip',
];
const SRC_PORT_KEYS = ['spt', 'src_port', 'source_port', 'sport'];
const DST_PORT_KEYS = ['dpt', 'dst_port', 'destination_port', 'dport'];
const HOST_KEYS = [
  'dst_host', 'hostname', 'host', 'server', 'asset', 'device', 'logger', 'target',
];

function readField(text: string, keys: string[]): string {
  for (const key of keys) {
    const pattern = new RegExp(
      `(?:^|[\\s,;|\\[("'])${key}"?\\s*[=:]\\s*"?([^\\s,;|\\])"']+)`,
      'i'
    );
    const match = text.match(pattern);
    if (match?.[1]) return match[1];
  }
  return '';
}

function firstIp(value: string): string {
  return value.match(IPV4_ONE_RE)?.[0] ?? '';
}

function parsePort(value: string): number {
  const match = value.match(/\b(\d{1,5})\b/);
  if (!match) return 0;
  const port = Number(match[1]);
  return port >= 1 && port <= 65535 ? port : 0;
}

function isInternalOrReserved(ip: string): boolean {
  const octets = ip.split('.').map(Number);
  if (octets.length !== 4) return false;
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

/** 로그 1줄에서 출발지/목적지 IP·포트와 대상 호스트명을 추출한다. */
export function extractNetworkTuple(line: string): NetworkTuple {
  const text = line ?? '';
  let srcIp = firstIp(readField(text, SRC_KEYS));
  let dstIp = firstIp(readField(text, DST_KEYS));
  let srcPort = parsePort(readField(text, SRC_PORT_KEYS));
  let dstPort = parsePort(readField(text, DST_PORT_KEYS));
  const hostname = readField(text, HOST_KEYS).replace(/^["']|["']$/g, '');

  // SSH 등 "from <IP> port <n>" 형태: port는 출발지 포트로 해석한다.
  const fromMatch = text.match(new RegExp(`\\bfrom\\s+(${IPV4})(?:\\s+port\\s+(\\d{1,5}))?`, 'i'));
  if (!srcIp && fromMatch) {
    srcIp = fromMatch[1];
    if (!srcPort && fromMatch[2]) srcPort = parsePort(fromMatch[2]);
  }

  // IP:port 표기에서 목적지 포트를 보강한다.
  const ipPorts = Array.from(text.matchAll(new RegExp(`(${IPV4}):(\\d{1,5})`, 'g')));
  for (const match of ipPorts) {
    const ip = match[1];
    const port = parsePort(match[2]);
    if (ip === dstIp && !dstPort) dstPort = port;
    if (!dstIp && ip !== srcIp) {
      dstIp = ip;
      if (!dstPort) dstPort = port;
    }
  }

  // 명시 필드가 없을 때만 등장 IP를 문맥으로 배정한다.
  if (!srcIp && !dstIp) {
    const ips = Array.from(new Set(text.match(IPV4_RE) ?? []));
    if (ips.length === 1) {
      if (isInternalOrReserved(ips[0])) dstIp = ips[0];
      else srcIp = ips[0];
    } else if (ips.length >= 2) {
      const [first, second] = ips;
      if (isInternalOrReserved(first) && !isInternalOrReserved(second)) {
        dstIp = first;
        srcIp = second;
      } else {
        srcIp = first;
        dstIp = second;
      }
    }
  }

  // "-> IP", "to IP" 표기 보강.
  if (!dstIp) {
    const arrow = text.match(new RegExp(`(?:->|=>|\\bto\\b)\\s*(${IPV4})`, 'i'));
    if (arrow) dstIp = arrow[1];
  }

  if (srcIp && dstIp && srcIp === dstIp) dstIp = '';

  return { srcIp, dstIp, srcPort, dstPort, hostname };
}

/** 목적지 IP를 안정적인 자산 ID로 변환한다. */
export function assetIdFromNetwork(dstIp: string, hostname: string): string {
  if (dstIp) return `asset-ip-${dstIp.replace(/[^0-9A-Za-z]+/g, '-')}`;
  if (hostname) return `asset-host-${hostname.replace(/[^0-9A-Za-z]+/g, '-').toLowerCase()}`;
  return 'asset-unknown';
}
