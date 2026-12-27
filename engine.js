"use strict";

const fs = require("node:fs");
const path = require("node:path");

/**
 * NetAudit — Cisco IOS / IOS-XE Configuration Security Auditor
 * Aligned with CIS Cisco IOS 15/16 Benchmark & Cisco Enterprise Hardening Guide
 */

const SEVERITY_WEIGHT = {
  CRITICAL: 15,
  HIGH: 9,
  MEDIUM: 5,
  LOW: 2,
};

function parseIosConfig(rawText) {
  const lines = String(rawText || "")
    .replace(/\r\n/g, "\n")
    .split("\n");

  const globalLines = [];
  const interfaces = [];
  const vtyBlocks = [];
  const conBlocks = [];
  const acls = [];
  let hostname = "Unknown-Device";
  let version = "Unknown";

  let currentSection = null; // { type, name, lines }
  let bannerEndToken = null;

  const flush = () => {
    if (!currentSection) return;
    if (currentSection.type === "interface") interfaces.push(currentSection);
    else if (currentSection.type === "vty") vtyBlocks.push(currentSection);
    else if (currentSection.type === "con") conBlocks.push(currentSection);
    else if (currentSection.type === "acl") acls.push(currentSection);
    currentSection = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (bannerEndToken !== null) {
      if (trimmed.includes(bannerEndToken)) bannerEndToken = null;
      continue;
    }

    if (!trimmed || trimmed === "!") {
      if (trimmed === "!") flush();
      continue;
    }

    const isIndented = /^\s+/.test(raw);
    if (!isIndented) {
      flush();
      const bannerM = trimmed.match(/^banner\s+(?:motd|login|exec)\s+(\^C|\S)/i);
      if (bannerM) {
        globalLines.push({ text: trimmed, lineNo: i + 1 });
        const tok = bannerM[1];
        const rest = trimmed.slice(bannerM[0].length);
        if (!rest.includes(tok)) bannerEndToken = tok;
        continue;
      }
      const hostM = trimmed.match(/^hostname\s+(\S+)/i);
      if (hostM) hostname = hostM[1];
      const verM = trimmed.match(/^version\s+(\S+)/i);
      if (verM) version = verM[1];

      if (/^interface\s+/i.test(trimmed)) {
        currentSection = { type: "interface", name: trimmed.replace(/^interface\s+/i, ""), lines: [], lineNo: i + 1 };
      } else if (/^line\s+vty\s+/i.test(trimmed)) {
        currentSection = { type: "vty", name: trimmed, lines: [], lineNo: i + 1 };
      } else if (/^line\s+con\s+/i.test(trimmed)) {
        currentSection = { type: "con", name: trimmed, lines: [], lineNo: i + 1 };
      } else if (/^ip\s+access-list\s+/i.test(trimmed)) {
        currentSection = { type: "acl", name: trimmed, lines: [], lineNo: i + 1 };
      } else {
        globalLines.push({ text: trimmed, lineNo: i + 1 });
      }
    } else if (currentSection) {
      currentSection.lines.push({ text: trimmed, lineNo: i + 1 });
    } else {
      globalLines.push({ text: trimmed, lineNo: i + 1 });
    }
  }
  flush();

  const isSwitch =
    interfaces.some((ifc) => ifc.lines.some((l) => /^switchport/i.test(l.text))) ||
    globalLines.some((l) => /^spanning-tree|^vlan\s+\d+/i.test(l.text));

  return { hostname, version, isSwitch, globalLines, interfaces, vtyBlocks, conBlocks, acls, lineCount: lines.length };
}

function hasGlobal(parsed, regex) {
  return parsed.globalLines.some((l) => regex.test(l.text));
}

function findGlobal(parsed, regex) {
  return parsed.globalLines.filter((l) => regex.test(l.text));
}

function auditCiscoConfig(rawText) {
  const parsed = parseIosConfig(rawText);
  const findings = [];
  const passed = [];

  const NIST_MAP = {
    "CIS-1.1": "IA-5", "CIS-1.2": "IA-5", "CIS-1.3": "AC-17", "CIS-1.4": "AC-17",
    "CIS-1.5": "AC-17", "CIS-1.6": "AC-11", "CIS-1.7": "CM-7", "CIS-1.8": "AC-8",
    "CIS-1.9": "AC-2", "CIS-2.1": "IA-5", "CIS-2.2": "AU-8", "CIS-2.3": "AU-2",
    "CIS-2.4": "SC-7", "L2-3.1": "SC-7", "L2-3.2": "AC-3", "L2-3.3": "SC-7",
    "L2-3.4": "SC-7", "L2-3.5": "CM-7", "L3-4.1": "SC-7", "L3-4.2": "AC-6",
    "L3-4.3": "AC-4", "L3-4.4": "AC-4",
  };

  const check = ({ id, cis, category, severity, title, condition, detailPass, detailFail, evidence = [], remediation }) => {
    const nist = NIST_MAP[id] || "CM-6";
    if (condition) {
      passed.push({ id, cis, nist, category, severity, title, detail: detailPass });
    } else {
      findings.push({ id, cis, nist, category, severity, title, detail: detailFail, evidence, remediation });
    }
  };

  // --- MANAGEMENT PLANE ---
  const hasEnableSecret = hasGlobal(parsed, /^enable\s+(?:algorithm-type\s+\S+\s+)?secret\s+/i);
  const weakEnablePw = findGlobal(parsed, /^enable\s+password\s+/i);
  check({
    id: "CIS-1.1",
    cis: "CIS 1.1.1",
    category: "Management Plane",
    severity: "CRITICAL",
    title: "Sử dụng enable secret (SHA/MD5) thay cho enable password",
    condition: hasEnableSecret && weakEnablePw.length === 0,
    detailPass: "Thiết bị đã cấu hình enable secret và không còn enable password yếu.",
    detailFail: !hasEnableSecret
      ? "Thiếu lệnh enable secret để bảo vệ đặc quyền EXEC (#)."
      : "Phát hiện enable password (dạng plaintext/Type 7 rất dễ giải mã).",
    evidence: weakEnablePw.map((l) => `Line ${l.lineNo}: ${l.text}`),
    remediation: "no enable password\nenable algorithm-type scrypt secret <MatKhauManh_12+KyTu>",
  });

  const hasPwEnc = hasGlobal(parsed, /^service\s+password-encryption$/i);
  check({
    id: "CIS-1.2",
    cis: "CIS 1.1.2",
    category: "Management Plane",
    severity: "HIGH",
    title: "Bật mã hóa mật khẩu cấu hình (service password-encryption)",
    condition: hasPwEnc,
    detailPass: "Đã bật service password-encryption.",
    detailFail: "Chưa bật service password-encryption; mật khẩu line/user có thể lộ dạng bản rõ trong show run.",
    remediation: "service password-encryption",
  });

  const hasSshV2 = hasGlobal(parsed, /^ip\s+ssh\s+version\s+2$/i);
  check({
    id: "CIS-1.3",
    cis: "CIS 2.1.1",
    category: "Management Plane",
    severity: "CRITICAL",
    title: "Bắt buộc sử dụng giao thức SSHv2 (ip ssh version 2)",
    condition: hasSshV2,
    detailPass: "Thiết bị đã khóa ở phiên bản SSHv2 an toàn.",
    detailFail: "Chưa cấu hình ip ssh version 2 (dễ bị hạ cấp xuống SSHv1 có lỗ hổng mật mã).",
    remediation: "ip domain-name congty.ute\ncrypto key generate rsa modulus 2048\nip ssh version 2",
  });

  const vtyAllowsTelnet = parsed.vtyBlocks.filter((v) => {
    const ti = v.lines.find((l) => /^transport\s+input\s+/i.test(l.text));
    if (!ti) return true; // default IOS allows telnet
    if (/^transport\s+input\s+none$/i.test(ti.text.trim())) return false;
    return /\btelnet\b|\ball\b/i.test(ti.text) || !/\bssh\b/i.test(ti.text);
  });
  check({
    id: "CIS-1.4",
    cis: "CIS 2.1.2",
    category: "Management Plane",
    severity: "CRITICAL",
    title: "Vô hiệu hóa Telnet trên các cổng quản trị VTY (chỉ cho SSH)",
    condition: parsed.vtyBlocks.length > 0 && vtyAllowsTelnet.length === 0,
    detailPass: "Tất cả line VTY đã khóa cứng transport input ssh.",
    detailFail: "Một hoặc nhiều line VTY vẫn cho phép Telnet (truyền mật khẩu bản rõ) hoặc chưa đặt transport input ssh.",
    evidence: vtyAllowsTelnet.map((v) => `Line ${v.lineNo}: ${v.name}`),
    remediation: "line vty 0 4\n transport input ssh\n login local",
  });

  const vtyNoAcl = parsed.vtyBlocks.filter((v) => !v.lines.some((l) => /^access-class\s+\S+\s+in$/i.test(l.text)));
  check({
    id: "CIS-1.5",
    cis: "CIS 2.1.3",
    category: "Management Plane",
    severity: "HIGH",
    title: "Giới hạn IP quản trị truy cập VTY bằng access-class",
    condition: parsed.vtyBlocks.length > 0 && vtyNoAcl.length === 0,
    detailPass: "Các line VTY đều đã gắn access-class lọc IP quản trị.",
    detailFail: "Line VTY chưa gắn access-class, cho phép mọi phân mạng thử kết nối SSH/Telnet vào thiết bị.",
    evidence: vtyNoAcl.map((v) => `Line ${v.lineNo}: ${v.name}`),
    remediation: "ip access-list standard MGMT-ONLY\n permit 192.168.10.0 0.0.0.255\nline vty 0 4\n access-class MGMT-ONLY in",
  });

  const linesNoTimeout = [...parsed.conBlocks, ...parsed.vtyBlocks].filter(
    (b) => !b.lines.some((l) => /^exec-timeout\s+(?:[1-9]\d*(?:\s+\d+)?|0\s+[1-9]\d*)$/i.test(l.text))
  );
  check({
    id: "CIS-1.6",
    cis: "CIS 1.2.4",
    category: "Management Plane",
    severity: "MEDIUM",
    title: "Thiết lập tự động ngắt phiên quản trị nhàn rỗi (exec-timeout)",
    condition: parsed.conBlocks.length + parsed.vtyBlocks.length > 0 && linesNoTimeout.length === 0,
    detailPass: "Tất cả cổng Console và VTY đều đã thiết lập exec-timeout.",
    detailFail: "Chưa cấu hình exec-timeout (hoặc đang để 0 0 không tự thoát), rủi ro bị chiếm phiên khi bỏ quên máy.",
    evidence: linesNoTimeout.map((b) => `Line ${b.lineNo}: ${b.name}`),
    remediation: "line con 0\n exec-timeout 5 0\nline vty 0 4\n exec-timeout 5 0",
  });

  const hasHttpPlain = hasGlobal(parsed, /^ip\s+http\s+server$/i) && !hasGlobal(parsed, /^no\s+ip\s+http\s+server$/i);
  check({
    id: "CIS-1.7",
    cis: "CIS 2.1.5",
    category: "Management Plane",
    severity: "HIGH",
    title: "Tắt giao diện Web quản trị HTTP không mã hóa (no ip http server)",
    condition: !hasHttpPlain,
    detailPass: "Không bật dịch vụ quản trị HTTP bản rõ.",
    detailFail: "Đang bật ip http server; nên tắt để tránh lộ thông tin xác thực và bề mặt tấn công Web UI.",
    remediation: "no ip http server\nno ip http secure-server",
  });

  const hasBanner = hasGlobal(parsed, /^banner\s+(motd|login)\s+/i);
  check({
    id: "CIS-1.8",
    cis: "CIS 1.3.1",
    category: "Management Plane",
    severity: "LOW",
    title: "Cấu hình thông báo cảnh báo pháp lý (banner motd / login)",
    condition: hasBanner,
    detailPass: "Đã có banner cảnh báo truy cập trái phép.",
    detailFail: "Thiếu banner motd/login cảnh báo pháp lý trước khi đăng nhập.",
    remediation: 'banner login ^C\nCANH BAO: He thong noi bo congty.ute. Moi truy cap trai phep deu bi ghi nhan!\n^C',
  });

  const hasAaa = hasGlobal(parsed, /^aaa\s+new-model$/i);
  check({
    id: "CIS-1.9",
    cis: "CIS 1.1.3",
    category: "Management Plane",
    severity: "MEDIUM",
    title: "Kích hoạt khung xác thực tập trung AAA (aaa new-model)",
    condition: hasAaa,
    detailPass: "Đã kích hoạt aaa new-model.",
    detailFail: "Chưa bật aaa new-model để chuẩn hóa xác thực, phân quyền và ghi nhật ký quản trị.",
    remediation: "aaa new-model\naaa authentication login default local",
  });

  // --- OPERATIONS & TELEMETRY ---
  const weakSnmp = findGlobal(parsed, /^snmp-server\s+community\s+(public|private)\b/i);
  check({
    id: "CIS-2.1",
    cis: "CIS 1.5.1",
    category: "Services & Logging",
    severity: "CRITICAL",
    title: "Không sử dụng chuỗi cộng đồng SNMP mặc định (public / private)",
    condition: weakSnmp.length === 0,
    detailPass: "Không phát hiện chuỗi SNMP mặc định public/private.",
    detailFail: "Phát hiện chuỗi SNMP mặc định (public/private), cho phép kẻ tấn công đọc hoặc sửa cấu hình từ xa.",
    evidence: weakSnmp.map((l) => `Line ${l.lineNo}: ${l.text}`),
    remediation: "no snmp-server community public\nno snmp-server community private\n! Nen chuyen sang SNMPv3 voi authPriv",
  });

  const hasTimestamps = hasGlobal(parsed, /^service\s+timestamps\s+log\s+datetime/i);
  check({
    id: "CIS-2.2",
    cis: "CIS 2.2.1",
    category: "Services & Logging",
    severity: "MEDIUM",
    title: "Gắn dấu thời gian chuẩn cho nhật ký sự kiện (service timestamps log datetime)",
    condition: hasTimestamps,
    detailPass: "Đã bật service timestamps log datetime phục vụ điều tra sự cố (IR).",
    detailFail: "Chưa bật dấu thời gian cho log; gây khó khăn lớn khi đối chiếu thời điểm tấn công.",
    remediation: "service timestamps log datetime msec localtime show-timezone",
  });

  const hasLogging = hasGlobal(parsed, /^logging\s+(buffered|host|\d+\.\d+\.\d+\.\d+)/i);
  check({
    id: "CIS-2.3",
    cis: "CIS 2.2.2",
    category: "Services & Logging",
    severity: "MEDIUM",
    title: "Bật lưu nhật ký cục bộ hoặc gửi về máy chủ Syslog/SIEM",
    condition: hasLogging,
    detailPass: "Đã cấu hình lưu log cục bộ hoặc đẩy về Syslog server.",
    detailFail: "Chưa cấu hình logging buffered hoặc logging host; mất dấu vết khi xảy ra sự cố an ninh.",
    remediation: "logging buffered 65536 informational\nlogging host 192.168.40.20",
  });

  const hasSourceRoute = !hasGlobal(parsed, /^no\s+ip\s+source-route$/i);
  check({
    id: "CIS-2.4",
    cis: "CIS 3.1.1",
    category: "Services & Logging",
    severity: "LOW",
    title: "Tắt tính năng định tuyến nguồn (no ip source-route)",
    condition: !hasSourceRoute,
    detailPass: "Đã vô hiệu hóa ip source-route.",
    detailFail: "Chưa cấu hình no ip source-route (có thể bị lợi dụng để vượt qua định tuyến kiểm soát).",
    remediation: "no ip source-route",
  });

  // --- LAYER 2 SECURITY (SWITCHES) ---
  if (parsed.isSwitch) {
    const hasDhcpSnoop = hasGlobal(parsed, /^ip\s+dhcp\s+snooping$/i);
    check({
      id: "L2-3.1",
      cis: "CIS L2-1",
      category: "Layer 2 Security",
      severity: "HIGH",
      title: "Kích hoạt DHCP Snooping chống máy chủ DHCP giả mạo (Rogue DHCP)",
      condition: hasDhcpSnoop,
      detailPass: "Đã bật ip dhcp snooping trên switch.",
      detailFail: "Chưa bật ip dhcp snooping; kẻ tấn công có thể cắm Rogue DHCP để thực hiện tấn công MITM.",
      remediation: "ip dhcp snooping\nip dhcp snooping vlan 10,20\nno ip dhcp snooping information option",
    });

    const accessPorts = parsed.interfaces.filter((ifc) =>
      ifc.lines.some((l) => /^switchport\s+mode\s+access$/i.test(l.text)) &&
      !ifc.lines.some((l) => /^shutdown$/i.test(l.text))
    );
    const accessWithPortSec = accessPorts.filter((ifc) =>
      ifc.lines.some((l) => /^switchport\s+port-security/i.test(l.text))
    );
    const accessMissingPortSec = accessPorts.filter(
      (ifc) => !ifc.lines.some((l) => /^switchport\s+port-security/i.test(l.text))
    );
    check({
      id: "L2-3.2",
      cis: "CIS L2-2",
      category: "Layer 2 Security",
      severity: "HIGH",
      title: "Áp dụng Port Security trên các cổng truy cập (chống MAC Flooding / cắm thiết bị lạ)",
      condition: accessPorts.length === 0 || accessMissingPortSec.length === 0,
      detailPass: `Đã áp dụng Port Security trên toàn bộ ${accessWithPortSec.length}/${accessPorts.length} cổng access hoạt động.`,
      detailFail: `Còn ${accessMissingPortSec.length}/${accessPorts.length} cổng access đang hoạt động chưa bật Port Security.`,
      evidence: accessMissingPortSec.slice(0, 6).map((ifc) => `Line ${ifc.lineNo}: interface ${ifc.name}`),
      remediation: "interface <AccessPort>\n switchport port-security\n switchport port-security maximum 1\n switchport port-security violation restrict\n switchport port-security mac-address sticky",
    });

    const trunkPorts = parsed.interfaces.filter((ifc) =>
      ifc.lines.some((l) => /^switchport\s+mode\s+trunk$/i.test(l.text))
    );
    const badNative = trunkPorts.filter((ifc) => {
      const nat = ifc.lines.find((l) => /^switchport\s+trunk\s+native\s+vlan\s+(\d+)/i.test(l.text));
      if (!nat) return true; // default native VLAN 1
      const v = parseInt(nat.text.match(/(\d+)$/)[1], 10);
      return v === 1 || v === 10 || v === 20;
    });
    check({
      id: "L2-3.3",
      cis: "CIS L2-3",
      category: "Layer 2 Security",
      severity: "MEDIUM",
      title: "Đổi Native VLAN trên đường Trunk sang VLAN chuyên dụng (chống VLAN Hopping)",
      condition: trunkPorts.length === 0 || badNative.length === 0,
      detailPass: "Các cổng Trunk đã dùng Native VLAN tách biệt khỏi VLAN 1 và VLAN người dùng.",
      detailFail: "Một số cổng Trunk vẫn dùng Native VLAN mặc định (VLAN 1) hoặc trùng VLAN người dùng (10/20), tiềm ẩn rủi ro Double Tagging.",
      evidence: badNative.map((ifc) => `Line ${ifc.lineNo}: interface ${ifc.name}`),
      remediation: "vlan 999\n name NATIVE_UNUSED\ninterface <TrunkPort>\n switchport trunk native vlan 999\n switchport nonegotiate",
    });

    const hasBpduGuard =
      hasGlobal(parsed, /^spanning-tree\s+portfast\s+bpduguard\s+default$/i) ||
      parsed.interfaces.some((ifc) => ifc.lines.some((l) => /^spanning-tree\s+bpduguard\s+enable$/i.test(l.text)));
    check({
      id: "L2-3.4",
      cis: "CIS L2-4",
      category: "Layer 2 Security",
      severity: "MEDIUM",
      title: "Bật BPDU Guard bảo vệ cây Spanning Tree trước switch giả mạo",
      condition: hasBpduGuard,
      detailPass: "Đã bật BPDU Guard chống chèn switch lạ làm thay đổi Root Bridge.",
      detailFail: "Chưa cấu hình spanning-tree portfast bpduguard default.",
      remediation: "spanning-tree portfast bpduguard default",
    });

    const unconfiguredOpenPorts = parsed.interfaces.filter(
      (ifc) =>
        /^(FastEthernet|GigabitEthernet)/i.test(ifc.name) &&
        ifc.lines.length === 0
    );
    check({
      id: "L2-3.5",
      cis: "CIS L2-5",
      category: "Layer 2 Security",
      severity: "MEDIUM",
      title: "Tắt (shutdown) các cổng vật lý không sử dụng trên Switch",
      condition: unconfiguredOpenPorts.length === 0,
      detailPass: "Không phát hiện cổng vật lý bỏ trống chưa tắt.",
      detailFail: `Phát hiện ${unconfiguredOpenPorts.length} cổng vật lý để trống chưa cấu hình shutdown và gán vào VLAN cách ly.`,
      evidence: unconfiguredOpenPorts.slice(0, 6).map((ifc) => `Line ${ifc.lineNo}: interface ${ifc.name}`),
      remediation: "interface range <UnusedPorts>\n switchport mode access\n switchport access vlan 999\n shutdown",
    });
  }

  // --- L3 / ACL SECURITY ---
  const broadPermitGlobal = findGlobal(parsed, /^access-list\s+\d+\s+permit\s+ip\s+any\s+any(?:\s+log(?:-input)?)?$/i);
  const broadPermitNamed = [];
  for (const blk of parsed.acls) {
    for (const l of blk.lines) {
      if (/^(?:\d+\s+)?permit\s+ip\s+any\s+any(?:\s+log(?:-input)?)?$/i.test(l.text)) {
        broadPermitNamed.push({ text: `${blk.name} -> ${l.text}`, lineNo: l.lineNo });
      }
    }
  }
  const broadPermit = [...broadPermitGlobal, ...broadPermitNamed];
  const allAclLines = parsed.globalLines.filter((l) => /^access-list\s+/i.test(l.text));
  const hasAnyAcl = allAclLines.length > 0 || parsed.acls.length > 0;
  check({
    id: "L3-4.1",
    cis: "CIS 3.3.1",
    category: "Access Control & Routing",
    severity: "MEDIUM",
    title: "Áp dụng danh sách kiểm soát truy cập (ACL) phân tách lưu lượng",
    condition: hasAnyAcl,
    detailPass: `Đã cấu hình chính sách ACL (${allAclLines.length + parsed.acls.length} mục/khối).`,
    detailFail: "Không phát hiện cấu hình ACL nào trên thiết bị.",
    remediation: "access-list 120 deny icmp 192.168.20.0 0.0.0.255 192.168.30.0 0.0.0.255 echo\ninterface Vlan20\n ip access-group 120 in",
  });

  if (broadPermit.length > 0) {
    findings.push({
      id: "L3-4.2",
      cis: "CIS 3.3.2",
      nist: "AC-6",
      category: "Access Control & Routing",
      severity: "LOW",
      title: "Rà soát luật 'permit ip any any' ở cuối danh sách ACL",
      detail: "Phát hiện luật 'permit ip any any'. Cần bảo đảm đây là chủ đích (outbound cho phép Internet sau khi đã deny cụ thể) và không áp dụng ở chiều Inbound từ vùng không tin cậy.",
      evidence: broadPermit.map((l) => `Line ${l.lineNo}: ${l.text}`),
      remediation: "! Uu tien nguyen tac Least Privilege: chi permit dung giao thuc/cong can thiet, ket thuc bang deny ip any any log",
    });
  }

  // --- STATEFUL ACL SEMANTIC ANALYSIS (ORPHANED ACL & RULE SHADOWING) ---
  const aclEntriesByName = new Map();
  for (const l of allAclLines) {
    const m = l.text.match(/^access-list\s+(\S+)\s+(.*)$/i);
    if (m) {
      if (!aclEntriesByName.has(m[1])) aclEntriesByName.set(m[1], []);
      aclEntriesByName.get(m[1]).push({ text: m[2].trim(), lineNo: l.lineNo });
    }
  }
  for (const blk of parsed.acls) {
    const m = blk.name.match(/^ip\s+access-list\s+(?:standard|extended)\s+(\S+)/i);
    if (m) {
      if (!aclEntriesByName.has(m[1])) aclEntriesByName.set(m[1], []);
      for (const l of blk.lines) aclEntriesByName.get(m[1]).push(l);
    }
  }

  if (aclEntriesByName.size > 0) {
    const boundAcls = new Set();
    for (const ifc of parsed.interfaces) {
      for (const l of ifc.lines) {
        const m = l.text.match(/^ip\s+access-group\s+(\S+)\s+(?:in|out)/i);
        if (m) boundAcls.add(m[1]);
      }
    }
    for (const blk of [...parsed.vtyBlocks, ...parsed.conBlocks]) {
      for (const l of blk.lines) {
        const m = l.text.match(/^access-class\s+(\S+)\s+(?:in|out)/i);
        if (m) boundAcls.add(m[1]);
      }
    }
    for (const l of parsed.globalLines) {
      const mNat = l.text.match(/^ip\s+nat\s+inside\s+source\s+list\s+(\S+)/i);
      if (mNat) boundAcls.add(mNat[1]);
      const mSnmp = l.text.match(/^snmp-server\s+community\s+\S+\s+(?:RO|RW)\s+(\S+)/i);
      if (mSnmp) boundAcls.add(mSnmp[1]);
      const mMatch = l.text.match(/^match\s+ip\s+address\s+(\S+)/i);
      if (mMatch) boundAcls.add(mMatch[1]);
    }

    const orphaned = Array.from(aclEntriesByName.keys()).filter((name) => !boundAcls.has(name));
    check({
      id: "L3-4.3",
      cis: "CIS 3.3.3",
      category: "Access Control & Routing",
      severity: "HIGH",
      title: "Đảm bảo mọi ACL đã khai báo đều được gắn vào Interface / VTY / NAT (chống Orphaned ACL)",
      condition: orphaned.length === 0,
      detailPass: "Tất cả các ACL đã khai báo đều được gắn đúng vị trí thực thi.",
      detailFail: `Phát hiện ${orphaned.length} ACL mồ côi (${orphaned.join(", ")}) đã viết nhưng quên gắn ip access-group / access-class — không có hiệu lực lọc lưu lượng!`,
      evidence: orphaned.map((n) => `ACL '${n}' chưa gắn vào bất kỳ Interface, Line VTY hay NAT nào`),
      remediation: orphaned.map((n) => `interface <TargetInterface>\n ip access-group ${n} in`).join("\n"),
    });

    const shadowedEvidence = [];
    for (const [aclName, rules] of aclEntriesByName.entries()) {
      const actionable = rules.filter((r) => !/^remark\b/i.test(r.text));
      let permitAllLine = null;
      for (const r of actionable) {
        if (permitAllLine && /^(?:(?:\d+\s+)?(?:deny|permit))\b/i.test(r.text)) {
          shadowedEvidence.push(`ACL ${aclName}: Line ${r.lineNo} ('${r.text}') bị vô hiệu hóa (shadowed) bởi Line ${permitAllLine.lineNo} ('${permitAllLine.text}')`);
        }
        if (/^(?:\d+\s+)?permit\s+(?:ip\s+any\s+any|any)(?:\s+log(?:-input)?)?\s*$/i.test(r.text)) {
          permitAllLine = permitAllLine || r;
        }
      }
    }
    check({
      id: "L3-4.4",
      cis: "CIS 3.3.4",
      category: "Access Control & Routing",
      severity: "CRITICAL",
      title: "Không để luật 'permit any' che khuất các luật 'deny' phía sau (ACL Shadowing)",
      condition: shadowedEvidence.length === 0,
      detailPass: "Thứ tự ưu tiên các dòng luật ACL hợp lệ, không có luật bị che khuất (shadowed).",
      detailFail: "Phát hiện lỗi nghiêm trọng ACL Shadowing: dòng 'permit ip any any' đặt phía trên làm vô hiệu hóa hoàn toàn các dòng 'deny' bên dưới!",
      evidence: shadowedEvidence,
      remediation: "! Sap xep lai thu tu ACL: dat cac dong 'deny' cu the len dau, 'permit' o cuoi danh sach",
    });
  }

  // Compute score
  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 2), 0);
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = "F";
  if (score >= 92) grade = "A+";
  else if (score >= 85) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 60) grade = "C";
  else if (score >= 45) grade = "D";

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, PASS: passed.length };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  return {
    meta: {
      hostname: parsed.hostname,
      version: parsed.version,
      deviceType: parsed.isSwitch ? "Cisco Switch (L2/L3)" : "Cisco Router",
      lineCount: parsed.lineCount,
      interfaceCount: parsed.interfaces.length,
      auditedAt: new Date().toISOString(),
    },
    score,
    grade,
    counts,
    findings,
    passed,
  };
}

function renderHtmlReport(report) {
  const esc = (s) =>
    String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  const badge = (sev) => {
    const colors = { CRITICAL: "#dc2626", HIGH: "#ea580c", MEDIUM: "#d97706", LOW: "#2563eb", PASS: "#16a34a" };
    return `<span style="background:${colors[sev] || "#475569"};color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700">${esc(sev)}</span>`;
  };

  const rows = report.findings
    .map(
      (f) => `<tr>
      <td><strong>${esc(f.id)}</strong><br><small>${esc(f.cis)} · NIST ${esc(f.nist || "CM-6")}</small></td>
      <td>${badge(f.severity)}</td>
      <td><strong>${esc(f.title)}</strong><br><span style="color:#475569">${esc(f.detail)}</span>${
        f.evidence && f.evidence.length ? `<pre style="background:#f1f5f9;padding:6px;font-size:11px;margin:6px 0 0">${esc(f.evidence.join("\n"))}</pre>` : ""
      }</td>
      <td><pre style="background:#0f172a;color:#e2e8f0;padding:8px;border-radius:6px;font-size:11px;margin:0;white-space:pre-wrap">${esc(f.remediation)}</pre></td>
    </tr>`
    )
    .join("");

  return `<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>NetAudit Report — ${esc(report.meta.hostname)}</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:24px auto;color:#0f172a;padding:0 16px}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:3px solid #036897;padding-bottom:12px}
.score{font-size:36px;font-weight:800;color:${report.score >= 80 ? "#16a34a" : report.score >= 60 ? "#d97706" : "#dc2626"}}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:16px 0}
.card{border:1px solid #cbd5e1;border-radius:8px;padding:10px;text-align:center;background:#f8fafc}
table{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px}
th,td{border:1px solid #cbd5e1;padding:10px;vertical-align:top;text-align:left}
th{background:#0f172a;color:#fff}</style></head><body>
<div class="hdr"><div><h1 style="margin:0">NetAudit — Báo Cáo Đánh Giá Bảo Mật Cisco IOS</h1>
<p style="margin:4px 0 0;color:#475569">Thiết bị: <strong>${esc(report.meta.hostname)}</strong> (${esc(report.meta.deviceType)}) | IOS ${esc(report.meta.version)} | Ngày quét: ${esc(report.meta.auditedAt)}</p></div>
<div style="text-align:right"><div class="score">${report.score}/100 (${esc(report.grade)})</div><small>CIS Benchmark Score</small></div></div>
<div class="cards">
<div class="card"><strong style="color:#dc2626;font-size:20px">${report.counts.CRITICAL}</strong><br>Critical</div>
<div class="card"><strong style="color:#ea580c;font-size:20px">${report.counts.HIGH}</strong><br>High</div>
<div class="card"><strong style="color:#d97706;font-size:20px">${report.counts.MEDIUM}</strong><br>Medium</div>
<div class="card"><strong style="color:#2563eb;font-size:20px">${report.counts.LOW}</strong><br>Low</div>
<div class="card"><strong style="color:#16a34a;font-size:20px">${report.counts.PASS}</strong><br>Passed</div>
</div>
<h2>Chi tiết lỗ hổng &amp; Khuyến nghị khắc phục (${report.findings.length})</h2>
<table><thead><tr><th style="width:95px">Mã / CIS</th><th style="width:90px">Mức độ</th><th>Mô tả &amp; Bằng chứng</th><th style="width:310px">Lệnh khắc phục (IOS CLI)</th></tr></thead>
<tbody>${rows || '<tr><td colspan="4" style="text-align:center;color:#16a34a;font-weight:700">Không phát hiện lỗ hổng cấu hình nào!</td></tr>'}</tbody></table>
</body></html>`;
}

function generateRemediationScript(report) {
  const lines = [
    `! ===================================================================`,
    `! NetAudit Automated Hardening Script`,
    `! Target Device : ${report.meta.hostname} (${report.meta.deviceType})`,
    `! Current Score : ${report.score}/100 (Grade ${report.grade})`,
    `! Findings      : ${report.findings.length}`,
    `! Generated At  : ${report.meta.auditedAt}`,
    `! ===================================================================`,
    `configure terminal`,
    ``,
  ];
  if (!report.findings.length) {
    lines.push(`! Device passed all CIS & NIST checks — no remediation needed.`);
  } else {
    for (const f of report.findings) {
      lines.push(`! [${f.severity}] ${f.id} (${f.cis} / NIST ${f.nist || "CM-6"}): ${f.title}`);
      lines.push(f.remediation);
      lines.push(`!`);
    }
  }
  lines.push(`end`);
  lines.push(`write memory`);
  return lines.join("\n") + "\n";
}

function compareConfigs(beforeRaw, afterRaw) {
  const before = auditCiscoConfig(beforeRaw);
  const after = auditCiscoConfig(afterRaw);
  const beforeIds = new Set(before.findings.map((f) => f.id));
  const afterIds = new Set(after.findings.map((f) => f.id));

  const fixed = before.findings.filter((f) => !afterIds.has(f.id));
  const regressions = after.findings.filter((f) => !beforeIds.has(f.id));
  const remaining = after.findings.filter((f) => beforeIds.has(f.id));

  return {
    before: { hostname: before.meta.hostname, score: before.score, grade: before.grade, findingCount: before.findings.length },
    after: { hostname: after.meta.hostname, score: after.score, grade: after.grade, findingCount: after.findings.length },
    scoreDelta: after.score - before.score,
    fixed,
    regressions,
    remaining,
  };
}

function auditFleetDirectory(dirPath) {
  const root = path.resolve(dirPath);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Thư mục Fleet không hợp lệ: ${root}`);
  }
  const files = fs.readdirSync(root).filter((f) => /\.(cfg|conf|txt|ios)$/i.test(f));
  const devices = files.map((file) => {
    const r = auditCiscoConfig(fs.readFileSync(path.join(root, file), "utf8"));
    return {
      file,
      hostname: r.meta.hostname,
      deviceType: r.meta.deviceType,
      version: r.meta.version,
      score: r.score,
      grade: r.grade,
      counts: r.counts,
      findingCount: r.findings.length,
    };
  }).sort((a, b) => a.score - b.score);

  const avgScore = devices.length
    ? Math.round(devices.reduce((s, d) => s + d.score, 0) / devices.length)
    : 0;
  const totalCritical = devices.reduce((s, d) => s + (d.counts.CRITICAL || 0), 0);

  return {
    directory: root,
    auditedAt: new Date().toISOString(),
    deviceCount: devices.length,
    averageScore: avgScore,
    totalCritical,
    devices,
  };
}

module.exports = { parseIosConfig, auditCiscoConfig, renderHtmlReport, generateRemediationScript, compareConfigs, auditFleetDirectory };
