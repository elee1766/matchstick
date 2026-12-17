## emit_text.nim - nftables text format emission from IR.

import std/[strutils, tables, sequtils, json]
import ./nft_ir
import ./writer

# ---------------------------------------------------------------------------
# String escaping for nftables text output
# ---------------------------------------------------------------------------

proc escapeNftString*(s: string): string =
  ## Escape a string for safe inclusion in nftables quoted contexts.
  ## Prevents injection via embedded quotes, backslashes, or newlines.
  result = newStringOfCap(s.len)
  for c in s:
    case c
    of '"':  result.add '\\'; result.add '"'
    of '\\': result.add '\\'; result.add '\\'
    of '\n': result.add '\\'; result.add 'n'
    of '\r': result.add '\\'; result.add 'r'
    of '\0': discard  # strip null bytes
    else:    result.add c

# ---------------------------------------------------------------------------
# Expr → text
# ---------------------------------------------------------------------------

proc toText*(e: Expr): string =
  if e == nil: return "null"
  case e.kind
  of ekString:   e.strVal
  of ekInt:      $e.intVal
  of ekBool:     (if e.boolVal: "1" else: "0")
  of ekPrefix:   e.prefixAddr & "/" & $e.prefixLen
  of ekRange:    e.rangeMin.toText & "-" & e.rangeMax.toText
  of ekSet:      "@" & e.setName
  of ekList:
    if e.listElems.len == 1: e.listElems[0].toText
    else: "{ " & e.listElems.mapIt(it.toText).join(", ") & " }"
  of ekConcat:   e.concatExprs.mapIt(it.toText).join(" . ")
  of ekPayload:  e.payloadProto & " " & e.payloadField
  of ekMeta:
    case e.metaKey
    of "iifname", "oifname", "iif", "oif", "iiftype", "oiftype": e.metaKey
    else: "meta " & e.metaKey
  of ekCt:
    var r = "ct"
    if e.ctDir != "": r &= " " & e.ctDir
    r & " " & e.ctKey
  of ekFib:      "fib " & e.fibFlags.join(" . ") & " " & e.fibResult
  of ekMap:      e.mapKey.toText & " map @" & e.mapData
  of ekElem:     e.elemVal.toText
  of ekVerdict:
    if e.verdictTarget != "": e.verdictKind & " " & e.verdictTarget
    else: e.verdictKind
  of ekBinOp:
    if e.binOp == "|": e.binLeft.toText & "|" & e.binRight.toText
    else: e.binLeft.toText & " " & e.binOp & " " & e.binRight.toText
  of ekAnonymousSet:
    if e.anonSetElems.len == 1: e.anonSetElems[0].toText
    elif e.anonSetElems.len > 0 and e.anonSetElems[0].kind == ekList:
      var parts: seq[string]
      for elem in e.anonSetElems:
        if elem.kind == ekList and elem.listElems.len == 2:
          parts.add elem.listElems[0].toText & " : " & elem.listElems[1].toText
        else: parts.add elem.toText
      "{ " & parts.join(", ") & " }"
    else:
      "{ " & e.anonSetElems.mapIt(it.toText).join(", ") & " }"

proc toMatchLeft*(e: Expr): string =
  if e == nil: return "null"
  case e.kind
  of ekBinOp:
    if e.binOp == "&":
      let r = if e.binRight.kind == ekList:
                "(" & e.binRight.listElems.mapIt(it.toText).join("|") & ")"
              else: "(" & e.binRight.toText & ")"
      e.binLeft.toMatchLeft & " & " & r
    else: e.binLeft.toMatchLeft & " " & e.binOp & " " & e.binRight.toText
  of ekConcat: e.concatExprs.mapIt(it.toMatchLeft).join(" . ")
  else: e.toText

proc toQuoted*(e: Expr): string =
  if e == nil: return "null"
  case e.kind
  of ekString: "\"" & escapeNftString(e.strVal) & "\""
  else: e.toText

# ---------------------------------------------------------------------------
# nftables JSON → text (for raw passthrough)
# ---------------------------------------------------------------------------

proc nftJsonToText*(j: JsonNode): string
  ## Forward declaration (handlers call back into this for nested expressions).

# nftables JSON → text handlers.
# The nftables JSON schema uses single-key objects as tagged unions:
# {"match": {...}}, {"accept": null}, {"payload": {...}}, etc.
# Each handler takes the inner value and returns text.

proc njtVerdict(tag: string, val: JsonNode): string = tag
proc njtMatch(tag: string, val: JsonNode): string =
  nftJsonToText(val.getOrDefault("left")) & " " &
    val.getOrDefault("op").getStr("==") & " " &
    nftJsonToText(val.getOrDefault("right"))
proc njtReject(tag: string, val: JsonNode): string =
  result = "reject"
  if "type" in val: result &= " with " & val["type"].getStr()
  if "expr" in val: result &= " " & val["expr"].getStr()
proc njtTarget(tag: string, val: JsonNode): string =
  tag & " " & val.getOrDefault("target").getStr()
proc njtLog(tag: string, val: JsonNode): string =
  result = "log"
  if "prefix" in val: result &= " prefix \"" & escapeNftString(val["prefix"].getStr()) & "\""
  if "level" in val: result &= " level " & val["level"].getStr()
proc njtLimit(tag: string, val: JsonNode): string =
  result = "limit rate "
  if val.getOrDefault("inv").getBool(false): result &= "over "
  result &= $val.getOrDefault("rate").getInt() & "/" & val.getOrDefault("per").getStr()
  let burst = val.getOrDefault("burst").getInt()
  if burst > 0: result &= " burst " & $burst & " packets"
proc njtPayload(tag: string, val: JsonNode): string =
  val.getOrDefault("protocol").getStr() & " " & val.getOrDefault("field").getStr()
proc njtMeta(tag: string, val: JsonNode): string =
  let key = val.getOrDefault("key").getStr()
  case key
  of "iifname", "oifname", "iif", "oif", "iiftype", "oiftype": key
  else: "meta " & key
proc njtCt(tag: string, val: JsonNode): string =
  result = "ct"
  if "dir" in val: result &= " " & val["dir"].getStr()
  result &= " " & val.getOrDefault("key").getStr()
proc njtPrefix(tag: string, val: JsonNode): string =
  val.getOrDefault("addr").getStr() & "/" & $val.getOrDefault("len").getInt()
proc njtRange(tag: string, val: JsonNode): string =
  if val.kind == JArray and val.len == 2:
    nftJsonToText(val[0]) & "-" & nftJsonToText(val[1])
  else: $val
proc njtConcat(tag: string, val: JsonNode): string =
  if val.kind == JArray:
    var parts: seq[string]
    for elem in val: parts.add nftJsonToText(elem)
    parts.join(" . ")
  else: $val
proc njtSet(tag: string, val: JsonNode): string =
  if val.kind == JArray:
    var parts: seq[string]
    for elem in val: parts.add nftJsonToText(elem)
    "{ " & parts.join(", ") & " }"
  elif val.kind == JString: "@" & val.getStr()
  else: $val
proc njtMangle(tag: string, val: JsonNode): string =
  nftJsonToText(val.getOrDefault("key")) & " set " & nftJsonToText(val.getOrDefault("value"))
proc formatNatTarget(addrStr: string, port: int): string =
  if port > 0:
    if ':' in addrStr and not addrStr.startsWith("["):
      "[" & addrStr & "]:" & $port
    else:
      addrStr & ":" & $port
  else:
    addrStr

proc njtNat(tag: string, val: JsonNode): string =
  let addrStr = val.getOrDefault("addr").getStr()
  let port = val.getOrDefault("port").getInt()
  tag & " " & val.getOrDefault("family").getStr("ip") & " to " & formatNatTarget(addrStr, port)

proc njtQueue(tag: string, val: JsonNode): string =
  result = "queue num " & $val.getOrDefault("num").getInt()
  let flags = val.getOrDefault("flags").getStr()
  if flags != "": result &= " " & flags

proc njtDup(tag: string, val: JsonNode): string =
  result = "dup to " & val.getOrDefault("addr").getStr()
  let dev = val.getOrDefault("dev").getStr()
  if dev != "": result &= " device " & dev

proc njtQuota(tag: string, val: JsonNode): string =
  result = "quota "
  if val.getOrDefault("inv").getBool(false): result &= "over "
  result &= $val.getOrDefault("val").getInt() & " " & val.getOrDefault("val_unit").getStr("bytes")

proc njtFib(tag: string, val: JsonNode): string =
  var flags: seq[string]
  if "flags" in val and val["flags"].kind == JArray:
    for f in val["flags"]: flags.add f.getStr()
  "fib " & flags.join(" . ") & " " & val.getOrDefault("result").getStr()

proc njtCtCount(tag: string, val: JsonNode): string =
  result = "ct count "
  if val.getOrDefault("inv").getBool(false): result &= "over "
  result &= $val.getOrDefault("val").getInt()

proc njtRedirect(tag: string, val: JsonNode): string =
  let port = val.getOrDefault("port").getInt()
  if port > 0: "redirect to :" & $port
  else: "redirect"

proc njtVmap(tag: string, val: JsonNode): string =
  nftJsonToText(val.getOrDefault("key")) & " vmap " & nftJsonToText(val.getOrDefault("data"))

proc njtBinOp(tag: string, val: JsonNode): string =
  if val.kind == JArray and val.len == 2:
    if tag == "|": nftJsonToText(val[0]) & "|" & nftJsonToText(val[1])
    else: nftJsonToText(val[0]) & " " & tag & " " & nftJsonToText(val[1])
  else: $val

var njtHandlers: Table[string, proc(tag: string, val: JsonNode): string]

proc initNjtHandlers() =
  for name in ["accept", "drop", "return", "counter", "masquerade", "notrack"]:
    njtHandlers[name] = njtVerdict
  njtHandlers["match"] = njtMatch
  njtHandlers["reject"] = njtReject
  njtHandlers["jump"] = njtTarget
  njtHandlers["goto"] = njtTarget
  njtHandlers["log"] = njtLog
  njtHandlers["limit"] = njtLimit
  njtHandlers["payload"] = njtPayload
  njtHandlers["meta"] = njtMeta
  njtHandlers["ct"] = njtCt
  njtHandlers["prefix"] = njtPrefix
  njtHandlers["range"] = njtRange
  njtHandlers["concat"] = njtConcat
  njtHandlers["set"] = njtSet
  njtHandlers["mangle"] = njtMangle
  njtHandlers["dnat"] = njtNat
  njtHandlers["snat"] = njtNat
  njtHandlers["tproxy"] = njtNat
  njtHandlers["queue"] = njtQueue
  njtHandlers["dup"] = njtDup
  njtHandlers["quota"] = njtQuota
  njtHandlers["fib"] = njtFib
  njtHandlers["ct count"] = njtCtCount
  njtHandlers["redirect"] = njtRedirect
  njtHandlers["vmap"] = njtVmap
  njtHandlers["|"] = njtBinOp
  njtHandlers["&"] = njtBinOp
initNjtHandlers()

proc nftJsonToText*(j: JsonNode): string =
  if j == nil or j.kind == JNull: return ""
  case j.kind
  of JString: return j.getStr()
  of JInt: return $j.getInt()
  of JFloat: return $j.getFloat()
  of JBool: return (if j.getBool(): "1" else: "0")
  of JArray:
    var parts: seq[string]
    for elem in j: parts.add nftJsonToText(elem)
    return parts.join(" ")
  of JObject:
    # nftables JSON objects are single-key tagged unions — extract the tag.
    for tag, val in j:
      if tag in njtHandlers:
        return njtHandlers[tag](tag, val)
      return $j  # unknown tag
    return $j    # empty object
  else:
    return $j

proc formatRawRuleExpr(r: JsonNode): string =
  if r != nil and "expr" in r and r["expr"].kind == JArray:
    var parts: seq[string]
    for expr in r["expr"]:
      parts.add nftJsonToText(expr)
    result = parts.join(" ")
    if "comment" in r and r["comment"].kind == JString:
      result &= " comment \"" & escapeNftString(r["comment"].getStr()) & "\""

proc nftJsonCmdToText*(w: var Writer, j: JsonNode) =
  ## Render a top-level nftables JSON command object as text.
  if j == nil or j.kind != JObject: return
  if "add" in j:
    let add = j["add"]
    if "chain" in add:
      let c = add["chain"]
      let name = c.getOrDefault("name").getStr()
      w.braced("chain " & name):
        if "type" in c:
          let prio = c.getOrDefault("prio").getInt()
          let hook = c.getOrDefault("hook").getStr()
          let typ = c.getOrDefault("type").getStr()
          let policy = c.getOrDefault("policy").getStr("accept")
          w.line("type " & typ & " hook " & hook & " priority " & $prio & "; policy " & policy & ";")
    if "rule" in add:
      let r = add["rule"]
      let chainName = r.getOrDefault("chain").getStr()
      let line = formatRawRuleExpr(r)
      if line != "":
        if chainName != "":
          w.braced("chain " & chainName):
            w.line(line)
        else:
          w.line(line)
    if "set" in add:
      let s = add["set"]
      let name = s.getOrDefault("name").getStr()
      w.braced("set " & name):
        if "type" in s: w.line("type " & s["type"].getStr())
        if "flags" in s and s["flags"].kind == JArray:
          var flags: seq[string]
          for f in s["flags"]: flags.add f.getStr()
          w.line("flags " & flags.join(", "))

# ---------------------------------------------------------------------------
# Stmt → text
# ---------------------------------------------------------------------------

proc emitStmt*(w: var Writer, s: Stmt) =
  case s.kind
  of skMatch:
    let left = s.matchLeft.toMatchLeft
    let right = s.matchRight.toText
    case s.matchOp
    of opEq, opIn: w.add left & " " & right
    of opNot:
      if s.matchRight.kind == ekList:
        w.add left & " ! " & s.matchRight.listElems.mapIt(it.toText).join(",")
      else: w.add left & " ! " & right
    of opNeq: w.add left & " != " & right
    else: w.add left & " " & $s.matchOp & " " & right
  of skAccept:     w.add "accept"
  of skDrop:       w.add "drop"
  of skReturn:     w.add "return"
  of skNotrack:    w.add "notrack"
  of skReject:
    w.add "reject"
    if s.rejectType != "": w.add " with " & s.rejectType
    if s.rejectExpr != "": w.add " " & s.rejectExpr
  of skJump:       w.add "jump " & s.jumpTarget
  of skGoto:       w.add "goto " & s.gotoTarget
  of skCounter:
    if s.counterName != "": w.add "counter name " & s.counterName
    else: w.add "counter"
  of skLog:
    w.add "log"
    if s.logPrefix != "": w.add " prefix \"" & escapeNftString(s.logPrefix) & "\""
    if s.logLevel != "": w.add " level " & s.logLevel
  of skLimit:
    w.add "limit rate "
    if s.limitInv: w.add "over "
    w.add $s.limitRate & "/" & s.limitPer
    if s.limitBurst > 0: w.add " burst " & $s.limitBurst & " packets"
  of skDnat:
    w.add "dnat " & s.dnatFamily & " to " & formatNatTarget(s.dnatAddr, s.dnatPort)
  of skSnat:
    w.add "snat " & s.snatFamily & " to " & formatNatTarget(s.snatAddr, s.snatPort)
  of skMasquerade:
    w.add "masquerade"
    if s.masqPort > 0: w.add " to :" & $s.masqPort
  of skRedirect:
    w.add "redirect to :" & $s.redirectPort
  of skTproxy:
    w.add "tproxy " & s.tproxyFamily & " to " & formatNatTarget(s.tproxyAddr, s.tproxyPort)
  of skVmap:    w.add s.vmapKey.toMatchLeft & " vmap " & s.vmapData.toText
  of skMangle:  w.add s.mangleKey.toText & " set " & s.mangleValue.toText
  of skUpdate:
    w.add "update @" & s.updateSet & " { " & s.updateKey.toMatchLeft
    for sub in s.updateStmts: w.add " "; w.emitStmt(sub)
    w.add " }"
  of skConnLimit:
    w.add "ct count "
    if s.connLimitFlags == "inverse": w.add "over "
    w.add $s.connLimitCount
  of skMssClamp:
    if s.mssClampSize > 0:
      w.add "tcp option maxseg size set " & $s.mssClampSize
    else:
      w.add "tcp option maxseg size set rt mtu"
  of skQueue:
    w.add "queue num " & $s.queueNum
    if s.queueFlags != "": w.add " " & s.queueFlags
  of skDup:
    w.add "dup to " & s.dupAddr
    if s.dupDev != "": w.add " device " & s.dupDev
  of skQuota:
    w.add "quota "
    if s.quotaInv: w.add "over "
    w.add $s.quotaVal & " " & s.quotaUnit
  of skRaw:
    w.add nftJsonToText(s.rawJson)

proc emitRuleLine(w: var Writer, stmts: seq[Stmt], comment: string) =
  w.addIndent()
  for i, s in stmts:
    if i > 0: w.add " "
    w.emitStmt(s)
  if comment != "": w.add " comment \"" & escapeNftString(comment) & "\""
  w.buf.add '\n'
  w.atLineStart = true

# ---------------------------------------------------------------------------
# Priority formatting
# ---------------------------------------------------------------------------

proc priorityText(hook, chainType: string, prio: int): string =
  let (baseName, baseVal) = case hook
    of "prerouting":
      if chainType == "nat": ("dstnat", -100) else: ("filter", 0)
    of "postrouting":
      if chainType == "nat": ("srcnat", 100) else: ("filter", 0)
    else: ("filter", 0)
  let diff = prio - baseVal
  if diff == 0: baseName
  elif diff > 0: baseName & " + " & $diff
  else: baseName & " - " & $(-diff)

# ---------------------------------------------------------------------------
# Top-level: NftRuleset → text
# ---------------------------------------------------------------------------

proc emitText*(rs: NftRuleset): string =
  var w = newWriter()

  # Group by table
  type TK = tuple[family, name: string]
  var tableOrder: seq[TK]
  var chains: Table[TK, seq[NftChain]]
  var rules: Table[TK, seq[NftRule]]
  var sets: Table[TK, seq[NftSet]]
  var maps: Table[TK, seq[NftMap]]

  var rawJsonCmds: Table[TK, seq[JsonNode]]

  for cmd in rs.nftables:
    case cmd.kind
    of nckAdd:
      case cmd.add.kind
      of nakTable:
        let t = cmd.add.table
        let key: TK = (t.family, t.name)
        if key notin chains:
          tableOrder.add key
          chains[key] = @[]; rules[key] = @[]; sets[key] = @[]; maps[key] = @[]
      of nakChain:
        let c = cmd.add.chain
        let key: TK = (c.family, c.table)
        if key in chains: chains[key].add c
      of nakRule:
        let r = cmd.add.rule
        let key: TK = (r.family, r.table)
        if key in rules: rules[key].add r
      of nakSet:
        let s = cmd.add.set
        let key: TK = (s.family, s.table)
        if key in sets: sets[key].add s
      of nakMap:
        let m = cmd.add.map
        let key: TK = (m.family, m.table)
        if key in maps: maps[key].add m
    of nckRaw:
      # Associate raw JSON commands with their declared target table (or main table)
      if tableOrder.len > 0:
        for rawCmd in cmd.rawCmds:
          var targetKey = tableOrder[0]
          if rawCmd != nil and rawCmd.kind == JObject and "add" in rawCmd and rawCmd["add"].kind == JObject:
            for _, obj in rawCmd["add"]:
              if obj.kind == JObject and "family" in obj and "table" in obj:
                let candidate: TK = (obj["family"].getStr(), obj["table"].getStr())
                if candidate in chains:
                  targetKey = candidate
                break
          rawJsonCmds.mgetOrPut(targetKey, @[]).add rawCmd
    else: discard

  for key in tableOrder:
    let (fam, name) = key
    let tblId = fam & " " & name

    # Atomic replacement: create table (if not exists), delete it (removes
    # all contents), then re-create with the full ruleset in one `nft -f` load.
    w.line("table " & tblId)
    w.line("delete table " & tblId)
    w.emptyLine()
    w.braced("table " & tblId):
      # Raw nftables JSON commands (injected via fw:raw_nft)
      # Group raw rules targeting raw chains inside their chain block so nft -f accepts them.
      let raws = rawJsonCmds.getOrDefault(key, @[])
      var rawChainRules: Table[string, seq[string]]
      var rawChainNames: seq[string]
      for rawJ in raws:
        if rawJ != nil and rawJ.kind == JObject and "add" in rawJ and rawJ["add"].kind == JObject:
          let add = rawJ["add"]
          if "chain" in add and add["chain"].kind == JObject:
            rawChainNames.add add["chain"].getOrDefault("name").getStr()
      for rawJ in raws:
        if rawJ != nil and rawJ.kind == JObject and "add" in rawJ and rawJ["add"].kind == JObject:
          let add = rawJ["add"]
          if "rule" in add and add["rule"].kind == JObject:
            let cname = add["rule"].getOrDefault("chain").getStr()
            if cname in rawChainNames:
              let line = formatRawRuleExpr(add["rule"])
              if line != "":
                rawChainRules.mgetOrPut(cname, @[]).add line
      for rawJ in raws:
        if rawJ != nil and rawJ.kind == JObject and "add" in rawJ and rawJ["add"].kind == JObject:
          let add = rawJ["add"]
          if "rule" in add and add["rule"].kind == JObject and
              add["rule"].getOrDefault("chain").getStr() in rawChainNames:
            continue  # emitted inside its raw chain block below
          if "chain" in add and add["chain"].kind == JObject:
            let c = add["chain"]
            let cname = c.getOrDefault("name").getStr()
            w.emptyLine()
            w.braced("chain " & cname):
              if "type" in c:
                let prio = c.getOrDefault("prio").getInt()
                let hook = c.getOrDefault("hook").getStr()
                let typ = c.getOrDefault("type").getStr()
                let policy = c.getOrDefault("policy").getStr("accept")
                w.line("type " & typ & " hook " & hook & " priority " & $prio & "; policy " & policy & ";")
              for rl in rawChainRules.getOrDefault(cname, @[]):
                w.line(rl)
            continue
        w.emptyLine()
        w.nftJsonCmdToText(rawJ)

      for s in sets[key]:
        w.emptyLine()
        w.braced("set " & s.name):
          w.line("type " & s.`type`)
          case s.kind
          of setkPlain:
            if s.plainElem.len > 0:
              w.line("elements = { " & s.plainElem.mapIt(it.toText).join(", ") & " }")
          of setkNamed:
            if s.flags.len > 0: w.line("flags " & s.flags.join(", "))
            if s.size > 0: w.line("size " & $s.size)
            if s.timeout > 0: w.line("timeout " & $s.timeout & "s")
            if s.elem.len > 0:
              w.line("elements = { " & s.elem.mapIt(it.toText).join(", ") & " }")

      for m in maps[key]:
        w.emptyLine()
        w.braced("map " & m.name):
          let typeStr = if m.`map` == "verdict": m.`type` & " : verdict"
                        else: m.`type` & " : " & m.`map`
          w.line("type " & typeStr)
          if m.flags.len > 0: w.line("flags " & m.flags.join(", "))
          if m.elem.len > 0:
            w.line("elements = {")
            w.indented:
              for i, elem in m.elem:
                let comma = if i < m.elem.len - 1: "," else: ""
                w.line(elem.key.toQuoted & " : " & elem.value.toText & comma)
            w.line("}")

      # Group rules by chain
      var chainRules: Table[string, seq[NftRule]]
      for r in rules[key]:
        if r.chain notin chainRules: chainRules[r.chain] = @[]
        chainRules[r.chain].add r

      for c in chains[key]:
        let cRules = chainRules.getOrDefault(c.name, @[])
        w.emptyLine()
        w.braced("chain " & c.name):
          case c.kind
          of chkRegular: discard
          of chkBase:
            let prio = priorityText(c.hook, c.`type`, c.prio)
            w.line("type " & c.`type` & " hook " & c.hook &
                   " priority " & prio & "; policy " & c.policy & ";")
          for r in cRules:
            w.emitRuleLine(r.expr, r.comment)

    w.emptyLine()

  w.result()
