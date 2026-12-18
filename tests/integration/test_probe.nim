## Network probe integration tests.
##
## Renders matchstick configs, applies the nftables ruleset inside isolated
## network namespaces, then sends real TCP probes to verify that accept /
## drop / reject verdicts work at the packet level.
##
## Input tests (two-namespace topology):
##   [client netns] -- veth -- [firewall netns + nftables]
##
## Forward/NAT tests (three-namespace topology):
##   [client netns] -- veth_lan -- [firewall netns] -- veth_wan -- [server netns]
##
## Uses probe_helper.py (pure stdlib Python 3, no pip dependencies) for the
## namespace/veth plumbing. Requires: nft, unshare, python3.

import unittest
import std/[json, os, osproc, streams, strutils, tables]

const projectRoot = currentSourcePath().parentDir().parentDir().parentDir()
const matchstickBin = projectRoot / "matchstick"
const probeHelper = projectRoot / "tests" / "integration" / "probe_helper.py"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

type
  ProbeVerdict* = enum
    pvAccept = "accept"
    pvDrop = "drop"
    pvReject = "reject"

  Probe* = object
    port: int
    expect: ProbeVerdict

  ForwardProbe* = object
    destIp: string
    destPort: int
    expectSrcIp: string
    expectBlocked: bool

  ProbeResult = object
    port: int
    expect, got: string
    ok: bool

var tmpCounter = 0
proc uniqueTempFile(prefix, ext: string): string =
  inc tmpCounter
  getTempDir() / (prefix & "_" & $getCurrentProcessId() & "_" & $tmpCounter & ext)

var renderCache: Table[string, tuple[text: string, ok: bool]]

proc renderConfig(config: string, flags = ""): tuple[text: string, ok: bool] =
  let key = flags & "\0" & config
  if key in renderCache:
    return renderCache[key]
  let tmpFile = uniqueTempFile("matchstick_probe", ".lua")
  writeFile(tmpFile, config)
  defer: removeFile(tmpFile)
  let cmd = matchstickBin & " render " & flags & " " & quoteShell(tmpFile) & " 2>/dev/null"
  let (output, exitCode) = execCmdEx(cmd)
  result = (output, exitCode == 0)
  renderCache[key] = result

proc parseHelperOutput(output: string, exitCode: int): seq[ProbeResult] =
  if exitCode != 0 or output.strip().len == 0:
    return @[ProbeResult(port: 0, expect: "run",
      got: "helper failed (" & $exitCode & "): " & output.strip(), ok: false)]
  try:
    let j = parseJson(output.strip())
    if not j["ok"].getBool():
      return @[ProbeResult(port: 0, expect: "ok", got: j.getOrDefault("error").getStr("unknown"), ok: false)]
    for r in j["results"]:
      result.add ProbeResult(
        port: r["port"].getInt(), expect: r["expect"].getStr(),
        got: r["got"].getStr(), ok: r["pass"].getBool())
  except:
    result.add ProbeResult(port: 0, expect: "parse", got: output.strip()[0..min(200, output.len-1)], ok: false)

proc runHelper(ruleset: string, spec: JsonNode): seq[ProbeResult] =
  ## Write ruleset + spec to temp files, invoke probe_helper.py via unshare.
  let rulesetFile = uniqueTempFile("matchstick_probe", ".nft")
  let specFile = uniqueTempFile("matchstick_probe_spec", ".json")
  writeFile(rulesetFile, ruleset)
  writeFile(specFile, $spec)
  defer:
    removeFile(rulesetFile)
    removeFile(specFile)

  let cmd = "unshare --user --net --map-root-user -- python3 " &
    quoteShell(probeHelper) & " " &
    quoteShell(rulesetFile) & " " &
    quoteShell(specFile) & " 2>&1"
  let (output, exitCode) = execCmdEx(cmd)
  return parseHelperOutput(output, exitCode)

type
  ProbeJob = object
    id: string
    config: string
    spec: JsonNode

var batchResults: Table[string, tuple[renderOk: bool, results: seq[ProbeResult]]]

proc runBatch(jobs: seq[ProbeJob]) =
  ## Execute independent probe jobs concurrently across available CPUs.
  if jobs.len == 0: return
  type ActiveProc = object
    id: string
    p: Process
    rulesetFile: string
    specFile: string

  let maxWorkers = max(1, countProcessors())
  var nextIdx = 0
  var active: seq[ActiveProc]

  while nextIdx < jobs.len or active.len > 0:
    while nextIdx < jobs.len and active.len < maxWorkers:
      let job = jobs[nextIdx]
      inc nextIdx
      let (text, ok) = renderConfig(job.config)
      if not ok:
        batchResults[job.id] = (false, @[])
        continue
      let rf = uniqueTempFile("matchstick_probe", ".nft")
      let sf = uniqueTempFile("matchstick_probe_spec", ".json")
      writeFile(rf, text)
      writeFile(sf, $job.spec)
      let p = startProcess("unshare",
        args = @["--user", "--net", "--map-root-user", "--", "python3", probeHelper, rf, sf],
        options = {poUsePath, poStdErrToStdOut})
      active.add ActiveProc(id: job.id, p: p, rulesetFile: rf, specFile: sf)

    var progressed = false
    var i = 0
    while i < active.len:
      if not active[i].p.running:
        let ap = active[i]
        active.del(i)
        let output = ap.p.outputStream.readAll()
        let ec = ap.p.waitForExit()
        ap.p.close()
        if fileExists(ap.rulesetFile): removeFile(ap.rulesetFile)
        if fileExists(ap.specFile): removeFile(ap.specFile)
        batchResults[ap.id] = (true, parseHelperOutput(output, ec))
        progressed = true
      else:
        inc i
    if not progressed and active.len > 0:
      sleep(10)

proc makeInputSpec(vethHost, hostAddr, clientAddr: string,
                   listenPorts: seq[int], probes: seq[Probe],
                   extraSetup: seq[string] = @[]): JsonNode =
  var probeArr = newJArray()
  for p in probes:
    probeArr.add(%*{"proto": "tcp", "port": p.port, "expect": $p.expect})
  var listenArr = newJArray()
  for port in listenPorts: listenArr.add(%port)
  var setupArr = newJArray()
  for cmd in extraSetup: setupArr.add(%cmd)
  %*{
    "host_addr": hostAddr, "client_addr": clientAddr,
    "veth_host": vethHost, "listen_ports": listenArr,
    "probes": probeArr, "extra_setup": setupArr,
  }

proc makeForwardSpec(lanIface, lanHostAddr, lanClientAddr,
                     wanIface, wanHostAddr, wanServerAddr: string,
                     serverPort: int, probes: seq[ForwardProbe],
                     extraSetup: seq[string] = @[]): JsonNode =
  var probeArr = newJArray()
  for p in probes:
    var pj = %*{"dest_ip": p.destIp, "dest_port": p.destPort, "expect_src_ip": p.expectSrcIp}
    if p.expectBlocked: pj["expect_blocked"] = %true
    probeArr.add(pj)
  var setupArr = newJArray()
  for cmd in extraSetup: setupArr.add(%cmd)
  %*{
    "mode": "forward",
    "lan_host_addr": lanHostAddr, "lan_client_addr": lanClientAddr, "lan_iface": lanIface,
    "wan_host_addr": wanHostAddr, "wan_server_addr": wanServerAddr, "wan_iface": wanIface,
    "server_port": serverPort, "probes": probeArr, "extra_setup": setupArr,
  }

proc runInputProbes(ruleset: string, vethHost, hostAddr, clientAddr: string,
                    listenPorts: seq[int], probes: seq[Probe],
                    extraSetup: seq[string] = @[]): seq[ProbeResult] =
  runHelper(ruleset, makeInputSpec(vethHost, hostAddr, clientAddr, listenPorts, probes, extraSetup))

proc runForwardProbes(ruleset: string,
                      lanIface, lanHostAddr, lanClientAddr,
                      wanIface, wanHostAddr, wanServerAddr: string,
                      serverPort: int, probes: seq[ForwardProbe],
                      extraSetup: seq[string] = @[]): seq[ProbeResult] =
  runHelper(ruleset, makeForwardSpec(lanIface, lanHostAddr, lanClientAddr,
    wanIface, wanHostAddr, wanServerAddr, serverPort, probes, extraSetup))

proc checkAllPass(results: seq[ProbeResult]) =
  for r in results:
    if not r.ok:
      echo "  FAIL port ", r.port, ": expected ", r.expect, " got ", r.got
    check r.ok

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------

let (_, nftEc) = execCmdEx("which nft 2>/dev/null")
let (_, unsEc) = execCmdEx("unshare --user --net --map-root-user -- true 2>/dev/null")
let (_, pyEc) = execCmdEx("which python3 2>/dev/null")
let canProbe = nftEc == 0 and unsEc == 0 and pyEc == 0

# ---------------------------------------------------------------------------
# Configs
# ---------------------------------------------------------------------------

const cfgSimple = """
local ssh = fw:service("ssh", "tcp", 22)
local http = fw:service("http", "tcp", 80)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
fw:policy(wan, self, "drop")
fw:rule(wan, self, "accept", ssh)
fw:rule(wan, self, "accept", http)
"""

const cfgTwoZone = """
local ssh = fw:service("ssh", "tcp", 22)
local http = fw:service("http", "tcp", 80)
local dns = fw:service("dns", {"tcp", "udp"}, 53)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")
fw:policy(wan, self, "drop")
fw:policy(lan, self, "reject")
fw:policy(lan, wan, "accept")
fw:policy("*", "*", "reject")
fw:rule(wan, self, "accept", ssh)
fw:rule(lan, self, "accept", dns)
fw:rule(lan, self, "accept", http)
"""

const cfgHosts = """
local ssh = fw:service("ssh", "tcp", 22)
local http = fw:service("http", "tcp", 80)
local self = fw:zone("fw")
local lan = fw:zone("lan", "eth1")
local admin = fw:host("admin", { zone = lan, addr = "172.16.0.10" })
local guest = fw:host("guest", { zone = lan, addr = "172.16.0.20" })
fw:policy(lan, self, "drop")
fw:rule(admin, self, "accept", ssh)
fw:rule(lan, self, "accept", http)
fw:rule(guest, self, "drop")
"""

const cfgPorts = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
fw:policy(wan, self, "drop")
fw:rule(wan, self, "accept", { proto = "tcp", port = { 80, 443, 8080 } })
fw:rule(wan, self, "accept", { proto = "tcp", port = "9000-9002" })
"""

const cfgWildcard = """
local ssh = fw:service("ssh", "tcp", 22)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")
fw:policy("*", "*", "reject")
fw:rule(wan, self, "accept", ssh)
fw:rule(lan, self, "accept", ssh)
"""

const cfgBareRule = """
local self = fw:zone("fw")
local lan = fw:zone("lan", "eth1")
local guest = fw:host("guest", { zone = lan, addr = "172.16.0.20" })
fw:policy(lan, self, "accept")
fw:rule(guest, self, "drop")
"""

const cfgIpList = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
fw:iplist("blocked", { type = "ipv4", elements = { "10.0.0.50" } })
fw:policy(wan, self, "drop")
fw:rule(wan, self, "drop", { saddr_list = "blocked" })
fw:rule(wan, self, "accept", { proto = "tcp", port = 80 })
"""

# Allowlist with CIDR: only trusted subnet gets access (wireguard-style)
const cfgIpListAllow = """
local ssh = fw:service("ssh", "tcp", 22)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")

fw:iplist("wg_peers", {
  type = "ipv4",
  flags = "interval",
  elements = { "10.0.0.0/28" },
})

fw:policy(wan, self, "drop")
fw:rule(wan, self, "accept", { service = ssh, saddr_list = "wg_peers" })
fw:rule(wan, self, "accept", { proto = "tcp", port = 80 })
"""

# daddr_list: only allow traffic to whitelisted destinations
const cfgDaddrList = """
local http = fw:service("http", "tcp", 80)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")

fw:iplist("allowed_dests", {
  type = "ipv4",
  flags = "interval",
  elements = { "192.168.1.0/24" },
})

fw:policy(lan, wan, "drop")
fw:policy("*", "*", "reject")

fw:rule(lan, wan, "accept", { service = http, daddr_list = "allowed_dests" })

fw:snat({ from = "10.0.0.0/24", oif = "eth0", masquerade = true })
"""

const cfgMultiIface = """
local ssh = fw:service("ssh", "tcp", 22)
local self = fw:zone("fw")
local lan = fw:zone("lan", { "eth1", "eth2" })
fw:policy(lan, self, "drop")
fw:rule(lan, self, "accept", ssh)
"""

const cfgSnat = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")
fw:policy(wan, self, "drop")
fw:policy(lan, wan, "accept")
fw:policy("*", "*", "reject")
fw:snat({ from = "10.0.0.0/24", oif = "eth0", masquerade = true })
"""

const cfgNoSnat = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")
fw:policy(wan, self, "drop")
fw:policy(lan, wan, "accept")
fw:policy("*", "*", "reject")
"""

const cfgStaticSnat = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local lan = fw:zone("lan", "eth1")
fw:policy(lan, wan, "accept")
fw:policy("*", "*", "reject")
fw:snat({ from = "10.0.0.0/24", oif = "eth0", addr = "192.168.1.100" })
"""

const cfgForwardZones = """
local self = fw:zone("fw")
local lan = fw:zone("lan", "eth1")
local dmz = fw:zone("dmz", "eth2")
fw:policy(lan, dmz, "accept")
fw:policy(dmz, lan, "drop")
fw:policy("*", "*", "reject")
fw:snat({ from = "10.0.0.0/24", oif = "eth2", masquerade = true })
"""

const cfgDnatForward = """
local http = fw:service("http", "tcp", 80)
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local dmz = fw:zone("dmz", "eth2")
local webserver = fw:host("webserver", { zone = dmz, addr = "172.16.0.10" })
fw:policy(wan, self, "drop")
fw:policy(wan, dmz, "drop")
fw:policy("*", "*", "reject")
fw:dnat({ iface = wan, service = http, dest = webserver })
fw:rule(wan, webserver, "accept", http)
fw:snat({ from = "192.168.1.0/24", oif = "eth2", masquerade = true })
"""

const cfgDnatRemap = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local dmz = fw:zone("dmz", "eth2")
local webserver = fw:host("webserver", { zone = dmz, addr = "172.16.0.10" })
fw:policy(wan, self, "drop")
fw:policy(wan, dmz, "drop")
fw:policy("*", "*", "reject")
fw:dnat({ iface = wan, proto = "tcp", port = 8080, dest = webserver, dest_port = 80 })
fw:rule(wan, webserver, "accept", { proto = "tcp", port = 80 })
fw:snat({ from = "192.168.1.0/24", oif = "eth2", masquerade = true })
"""

const cfgDnatNoRule = """
local self = fw:zone("fw")
local wan = fw:zone("wan", "eth0")
local dmz = fw:zone("dmz", "eth2")
local webserver = fw:host("webserver", { zone = dmz, addr = "172.16.0.10" })
fw:policy(wan, self, "drop")
fw:policy(wan, dmz, "drop")
fw:policy("*", "*", "reject")
fw:dnat({ iface = wan, proto = "tcp", port = 8080, dest = webserver, dest_port = 80 })
fw:snat({ from = "192.168.1.0/24", oif = "eth2", masquerade = true })
"""

# ---------------------------------------------------------------------------
# Pre-run all probes in parallel when running the full suite (no CLI filter)
# ---------------------------------------------------------------------------

proc checkJob(id, config: string, spec: JsonNode) =
  if id in batchResults:
    let br = batchResults[id]
    check br.renderOk
    if br.renderOk:
      checkAllPass br.results
  else:
    let (text, ok) = renderConfig(config)
    check ok
    if ok:
      checkAllPass runHelper(text, spec)

let allProbeSpecs = [
  ProbeJob(id: "basic", config: cfgSimple,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.2/24", @[22, 80, 443, 8080],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvAccept),
        Probe(port: 443, expect: pvDrop), Probe(port: 8080, expect: pvDrop)])),
  ProbeJob(id: "twozone_wan", config: cfgTwoZone,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.2/24", @[22, 80, 443],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvDrop),
        Probe(port: 443, expect: pvDrop)],
      @["ip link add eth1 type dummy", "ip link set eth1 up", "ip addr add 172.16.0.1/24 dev eth1"])),
  ProbeJob(id: "twozone_lan", config: cfgTwoZone,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.2/24", @[22, 53, 80, 443],
      @[Probe(port: 53, expect: pvAccept), Probe(port: 80, expect: pvAccept),
        Probe(port: 22, expect: pvReject), Probe(port: 443, expect: pvReject)],
      @["ip link add eth0 type dummy", "ip link set eth0 up", "ip addr add 10.0.0.1/24 dev eth0"])),
  ProbeJob(id: "hosts_admin", config: cfgHosts,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.10/24", @[22, 80, 443],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvAccept),
        Probe(port: 443, expect: pvDrop)])),
  ProbeJob(id: "hosts_guest", config: cfgHosts,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.20/24", @[22, 80, 443],
      @[Probe(port: 80, expect: pvAccept), Probe(port: 22, expect: pvDrop),
        Probe(port: 443, expect: pvDrop)])),
  ProbeJob(id: "hosts_random", config: cfgHosts,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.99/24", @[22, 80, 443],
      @[Probe(port: 80, expect: pvAccept), Probe(port: 22, expect: pvDrop),
        Probe(port: 443, expect: pvDrop)])),
  ProbeJob(id: "ports", config: cfgPorts,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.2/24", @[22, 80, 443, 8080, 9000, 9001, 9002, 9003],
      @[Probe(port: 80, expect: pvAccept), Probe(port: 443, expect: pvAccept),
        Probe(port: 8080, expect: pvAccept), Probe(port: 9000, expect: pvAccept),
        Probe(port: 9001, expect: pvAccept), Probe(port: 9002, expect: pvAccept),
        Probe(port: 9003, expect: pvDrop), Probe(port: 22, expect: pvDrop)])),
  ProbeJob(id: "wildcard", config: cfgWildcard,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.2/24", @[22, 80, 443],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvReject),
        Probe(port: 443, expect: pvReject)],
      @["ip link add eth1 type dummy", "ip link set eth1 up"])),
  ProbeJob(id: "bare_guest", config: cfgBareRule,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.20/24", @[22, 80],
      @[Probe(port: 22, expect: pvDrop), Probe(port: 80, expect: pvDrop)])),
  ProbeJob(id: "bare_other", config: cfgBareRule,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.99/24", @[22, 80],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvAccept)])),
  ProbeJob(id: "iplist_blocked", config: cfgIpList,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.50/24", @[80],
      @[Probe(port: 80, expect: pvDrop)])),
  ProbeJob(id: "iplist_normal", config: cfgIpList,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.2/24", @[80],
      @[Probe(port: 80, expect: pvAccept)])),
  ProbeJob(id: "iplist_allow_in", config: cfgIpListAllow,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.5/24", @[22, 80, 443],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvAccept),
        Probe(port: 443, expect: pvDrop)])),
  ProbeJob(id: "iplist_allow_out", config: cfgIpListAllow,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.50/24", @[22, 80],
      @[Probe(port: 22, expect: pvDrop), Probe(port: 80, expect: pvAccept)])),
  ProbeJob(id: "iplist_allow_b15", config: cfgIpListAllow,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.15/24", @[22],
      @[Probe(port: 22, expect: pvAccept)])),
  ProbeJob(id: "iplist_allow_b16", config: cfgIpListAllow,
    spec: makeInputSpec("eth0", "10.0.0.1/24", "10.0.0.16/24", @[22],
      @[Probe(port: 22, expect: pvDrop)])),
  ProbeJob(id: "daddr_allow", config: cfgDaddrList,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth0", "192.168.1.1/24", "192.168.1.2/24", 80,
      @[ForwardProbe(destIp: "192.168.1.2", destPort: 80, expectSrcIp: "192.168.1.1")])),
  ProbeJob(id: "daddr_block", config: cfgDaddrList,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth0", "172.16.0.1/24", "172.16.0.10/24", 80,
      @[ForwardProbe(destIp: "172.16.0.10", destPort: 80, expectBlocked: true)])),
  ProbeJob(id: "multi_eth1", config: cfgMultiIface,
    spec: makeInputSpec("eth1", "172.16.0.1/24", "172.16.0.2/24", @[22, 80],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvDrop)],
      @["ip link add eth2 type dummy", "ip link set eth2 up"])),
  ProbeJob(id: "multi_eth2", config: cfgMultiIface,
    spec: makeInputSpec("eth2", "172.16.0.1/24", "172.16.0.2/24", @[22, 80],
      @[Probe(port: 22, expect: pvAccept), Probe(port: 80, expect: pvDrop)],
      @["ip link add eth1 type dummy", "ip link set eth1 up"])),
  ProbeJob(id: "snat_masq", config: cfgSnat,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth0", "192.168.1.1/24", "192.168.1.2/24", 8888,
      @[ForwardProbe(destIp: "192.168.1.2", destPort: 8888, expectSrcIp: "192.168.1.1")])),
  ProbeJob(id: "snat_none", config: cfgNoSnat,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth0", "192.168.1.1/24", "192.168.1.2/24", 8888,
      @[ForwardProbe(destIp: "192.168.1.2", destPort: 8888, expectSrcIp: "10.0.0.2")])),
  ProbeJob(id: "snat_static", config: cfgStaticSnat,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth0", "192.168.1.1/24", "192.168.1.2/24", 8888,
      @[ForwardProbe(destIp: "192.168.1.2", destPort: 8888, expectSrcIp: "192.168.1.100")],
      @["ip addr add 192.168.1.100/24 dev eth0"])),
  ProbeJob(id: "fwd_lan_dmz", config: cfgForwardZones,
    spec: makeForwardSpec("eth1", "10.0.0.1/24", "10.0.0.2/24",
      "eth2", "172.16.0.1/24", "172.16.0.10/24", 8888,
      @[ForwardProbe(destIp: "172.16.0.10", destPort: 8888, expectSrcIp: "172.16.0.1")])),
  ProbeJob(id: "dnat_fwd", config: cfgDnatForward,
    spec: makeForwardSpec("eth0", "192.168.1.1/24", "192.168.1.2/24",
      "eth2", "172.16.0.1/24", "172.16.0.10/24", 80,
      @[ForwardProbe(destIp: "192.168.1.1", destPort: 80, expectSrcIp: "172.16.0.1")])),
  ProbeJob(id: "dnat_remap", config: cfgDnatRemap,
    spec: makeForwardSpec("eth0", "192.168.1.1/24", "192.168.1.2/24",
      "eth2", "172.16.0.1/24", "172.16.0.10/24", 80,
      @[ForwardProbe(destIp: "192.168.1.1", destPort: 8080, expectSrcIp: "172.16.0.1")])),
  ProbeJob(id: "dnat_norule", config: cfgDnatNoRule,
    spec: makeForwardSpec("eth0", "192.168.1.1/24", "192.168.1.2/24",
      "eth2", "172.16.0.1/24", "172.16.0.10/24", 80,
      @[ForwardProbe(destIp: "192.168.1.1", destPort: 8080, expectBlocked: true)])),
]

var jobById: Table[string, ProbeJob]
for j in allProbeSpecs: jobById[j.id] = j

if canProbe and paramCount() == 0:
  runBatch(@allProbeSpecs)

proc runNamed(id: string) =
  let j = jobById[id]
  checkJob(j.id, j.config, j.spec)

# ---------------------------------------------------------------------------
# Tests: input chain
# ---------------------------------------------------------------------------

suite "probe: basic accept/drop":
  test "accepted ports connect, dropped ports time out":
    if not canProbe: skip()
    else: runNamed("basic")

suite "probe: drop vs reject":
  test "WAN drops, LAN rejects":
    if not canProbe: skip()
    else: runNamed("twozone_wan")

  test "LAN: dns+http accepted, others rejected":
    if not canProbe: skip()
    else: runNamed("twozone_lan")

suite "probe: host-specific rules":
  test "admin gets SSH":
    if not canProbe: skip()
    else: runNamed("hosts_admin")

  test "guest is blocked except HTTP":
    if not canProbe: skip()
    else: runNamed("hosts_guest")

  test "random LAN host gets zone-level rules only":
    if not canProbe: skip()
    else: runNamed("hosts_random")

suite "probe: multi-port and port ranges":
  test "multi-port set and port range":
    if not canProbe: skip()
    else: runNamed("ports")

suite "probe: wildcard default policy":
  test "wildcard reject for unlisted zone pairs":
    if not canProbe: skip()
    else: runNamed("wildcard")

suite "probe: bare rule (no service)":
  test "bare drop blocks all traffic from host":
    if not canProbe: skip()
    else:
      runNamed("bare_guest")
      runNamed("bare_other")

suite "probe: IP list / saddr_list":
  test "blocked IP is dropped before accept rule":
    if not canProbe: skip()
    else:
      runNamed("iplist_blocked")
      runNamed("iplist_normal")

suite "probe: IP list allowlist (wireguard-style)":
  test "trusted CIDR gets SSH, untrusted does not":
    if not canProbe: skip()
    else: runNamed("iplist_allow_in")

  test "IP outside trusted CIDR is denied SSH":
    if not canProbe: skip()
    else: runNamed("iplist_allow_out")

  test "IP at boundary of CIDR range":
    if not canProbe: skip()
    else:
      runNamed("iplist_allow_b15")
      runNamed("iplist_allow_b16")

suite "probe: daddr_list (destination filtering)":
  test "traffic to allowed destination passes, others blocked":
    if not canProbe: skip()
    else: runNamed("daddr_allow")

  test "traffic to disallowed destination is blocked":
    if not canProbe: skip()
    else: runNamed("daddr_block")

suite "probe: multiple interfaces per zone":
  test "both interfaces get same rules":
    if not canProbe: skip()
    else:
      runNamed("multi_eth1")
      runNamed("multi_eth2")

# ---------------------------------------------------------------------------
# Tests: forward chain / NAT
# ---------------------------------------------------------------------------

suite "probe: SNAT/masquerade":
  test "masquerade rewrites source IP":
    if not canProbe: skip()
    else: runNamed("snat_masq")

  test "without masquerade, original source IP preserved":
    if not canProbe: skip()
    else: runNamed("snat_none")

suite "probe: static SNAT":
  test "static SNAT rewrites to specified address":
    if not canProbe: skip()
    else: runNamed("snat_static")

suite "probe: forward between non-fw zones":
  test "LAN to DMZ forwarding":
    if not canProbe: skip()
    else: runNamed("fwd_lan_dmz")

suite "probe: DNAT forwarding":
  test "DNAT + masquerade forwards to internal server":
    if not canProbe: skip()
    else: runNamed("dnat_fwd")

  test "DNAT with port remap (8080 -> 80)":
    if not canProbe: skip()
    else: runNamed("dnat_remap")

  test "DNAT without forward rule is blocked":
    if not canProbe: skip()
    else: runNamed("dnat_norule")
