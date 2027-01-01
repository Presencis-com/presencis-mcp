import { ACL, GROUP, K8S, NACL, bytes, codes, ensure, input, limits, shape } from './firewall-schema.mjs';

export const addressEnd = 4294967296;
export const portEnd = 65536;
const protocolNames = ['tcp', 'udp', 'icmp', 'any'];
const priorityProtocols = ['6', '17', '1', '-1'];
const unrestricted = Object.freeze([0, portEnd]);
const anyAddress = Object.freeze([0, addressEnd]);

function ipInteger(text) {
  const [a, b, c, d] = text.split('.').map(Number);
  return a * 16777216 + b * 65536 + c * 256 + d;
}

function decodePrefix(text) {
  const slash = text.indexOf('/');
  const address = ipInteger(text.slice(0, slash));
  const width = 2 ** (32 - Number(text.slice(slash + 1)));
  ensure(Math.floor(address / width) * width === address);
  return [address, address + width];
}

function encodeIp(value) {
  const octets = [];
  for (let n = 3; n >= 0; n--) {
    const divisor = 256 ** n;
    octets.push(Math.floor(value / divisor));
    value %= divisor;
  }
  return octets.join('.');
}

function prefixText(low, high) {
  return encodeIp(low) + '/' + (32 - Math.log2(high - low));
}

function matchRegion(intervals, protocol, action, index) {
  return { lower: intervals.map(pair => pair[0]), upper: intervals.map(pair => pair[1]), protocol, action, index };
}

function transport(from, to) {
  ensure(from <= to);
  return [from, to + 1];
}

function canonical(rule, index) {
  const protocol = protocolNames.indexOf(rule.protocol);
  const intervals = [decodePrefix(rule.src_cidr), decodePrefix(rule.dst_cidr), transport(...rule.src_ports), transport(...rule.dst_ports)];
  if (protocol >= 2) {
    ensure(intervals[2][0] === 0 && intervals[2][1] === portEnd && intervals[3][0] === 0 && intervals[3][1] === portEnd);
  }
  return matchRegion(intervals, protocol, rule.action === 'allow', index);
}

function readAcl(entry, expectedEgress, priorities) {
  ensure(entry.Egress === expectedEgress && !priorities.has(entry.RuleNumber));
  priorities.add(entry.RuleNumber);
  const protocol = priorityProtocols.indexOf(entry.Protocol);
  return { protocol, prefix: entry.CidrBlock, action: entry.RuleAction === 'allow',
    port: protocol < 2 ? transport(entry.PortRange.From, entry.PortRange.To) : unrestricted };
}

function readGroup(entry) {
  const protocol = entry.IpProtocol === '-1' ? 3 : protocolNames.indexOf(entry.IpProtocol);
  return { protocol, prefix: entry.IpRanges[0].CidrIp, action: true,
    port: protocol < 2 ? transport(entry.FromPort, entry.ToPort) : unrestricted };
}

function readNetwork(entry, egress) {
  const peer = egress ? entry.to[0] : entry.from[0];
  const { protocol, port, endPort = port } = entry.ports[0];
  return { protocol: protocol === 'TCP' ? 0 : 1, prefix: peer.ipBlock.cidr, action: true, port: transport(port, endPort) };
}

function declared(entries, domain) {
  const queue = [];
  const seen = new Set();
  for (const entry of entries) {
    ensure(!seen.has(entry.id));
    seen.add(entry.id);
    const range = canonical(entry);
    for (let i = 0; i < 4; i++) {
      range.lower[i] = Math.max(range.lower[i], domain[i][0]);
      range.upper[i] = Math.min(range.upper[i], domain[i][1]);
    }
    if (range.lower.every((low, i) => low < range.upper[i])) queue.push({ ...range, id: entry.id });
  }
  queue.sort((a, b) => a.id === b.id ? 0 : a.id < b.id ? -1 : 1);
  return queue;
}

export function interpret(request, canonicalize, output = false) {
  const invalid = shape(request, input);
  ensure(invalid === 0, invalid === 2 ? 'invalid_fields' : undefined);
  ensure(bytes(canonicalize(request)) <= limits.request, output ? codes.output : undefined);
  const { dialect, direction, local_cidr, document } = request.policy;
  const egress = direction === 'egress';
  const generic = dialect === ACL;
  const ordered = generic || dialect === NACL;
  const defaultAction = generic && document.default_action === 'allow';
  const near = egress ? 0 : 1;
  const domain = [anyAddress, anyAddress, unrestricted, unrestricted];
  if (!generic) domain[near] = decodePrefix(local_cidr);
  let path;
  let nativeRules;
  switch (dialect) {
    case ACL: path = ['rules']; nativeRules = document.rules; break;
    case NACL: path = ['Entries']; nativeRules = document.Entries; break;
    case GROUP:
      path = [egress ? 'IpPermissionsEgress' : 'IpPermissions']; nativeRules = document[path[0]]; break;
    default: path = ['spec', direction]; nativeRules = document.spec[direction];
  }
  ensure(nativeRules.length + request.forbidden_exposures.length + request.required_flows.length <= limits.rectangles);
  const priorities = new Set();
  const rules = nativeRules.map((entry, index) => {
    if (generic) return canonical(entry, index);
    const decoded = dialect === NACL ? readAcl(entry, egress, priorities) :
      dialect === GROUP ? readGroup(entry) : readNetwork(entry, egress);
    const intervals = [...domain];
    intervals[1 - near] = decodePrefix(decoded.prefix);
    intervals[3] = decoded.port;
    return matchRegion(intervals, decoded.protocol, decoded.action, index);
  });
  if (dialect === NACL) rules.sort((a, b) => nativeRules[a.index].RuleNumber - nativeRules[b.index].RuleNumber);
  return { request, document, path, dialect, egress, near, ordered, defaultAction, domain, rules, nativeRules,
    rejected: declared(request.forbidden_exposures, domain), required: declared(request.required_flows, domain) };
}

export function allowsMatch(rule, point, protocol) {
  return (rule.protocol === protocol || rule.protocol === 3) &&
    point.every((coordinate, index) => coordinate >= rule.lower[index] && coordinate < rule.upper[index]);
}

export function concrete(point, protocol) {
  return { src_ip: encodeIp(point[0]), dst_ip: encodeIp(point[1]), protocol: protocol === 3 ? 0 : protocolNames[protocol],
    src_port: protocol > 1 ? 0 : point[2], dst_port: protocol > 1 ? 0 : point[3] };
}

export function materialize(model, rules) {
  const document = structuredClone(model.document);
  const entries = rules.map(({ lower, upper, protocol, action }, index) => {
    const effect = action ? 'allow' : 'deny';
    const source = prefixText(lower[0], upper[0]);
    const destination = prefixText(lower[1], upper[1]);
    const peer = model.egress ? destination : source;
    const name = protocolNames[protocol];
    const port = lower[3];
    const end = upper[3] - 1;
    switch (model.dialect) {
      case ACL: return { action: effect, src_cidr: source, dst_cidr: destination, protocol: name,
        src_ports: [lower[2], upper[2] - 1], dst_ports: [port, end] };
      case NACL: {
        const rule = { RuleNumber: 100 + index * 100, RuleAction: effect, Egress: model.egress,
          CidrBlock: peer, Protocol: priorityProtocols[protocol] };
        if (protocol < 2) rule.PortRange = { From: port, To: end };
        if (protocol === 2) rule.IcmpTypeCode = { Type: -1, Code: -1 };
        return rule;
      }
      case GROUP: {
        const rule = { IpProtocol: protocol === 3 ? '-1' : name, IpRanges: [{ CidrIp: peer }] };
        if (protocol < 3) {
          rule.FromPort = protocol === 2 ? -1 : port;
          rule.ToPort = protocol === 2 ? -1 : end;
        }
        return rule;
      }
      case K8S: {
        const transport = { protocol: name.toUpperCase(), port };
        if (end !== port) transport.endPort = end;
        return { [model.egress ? 'to' : 'from']: [{ ipBlock: { cidr: peer } }], ports: [transport] };
      }
    }
  });
  const parent = model.path.length === 1 ? document : document[model.path[0]];
  parent[model.path.at(-1)] = entries;
  return document;
}
