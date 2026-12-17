## WASM entry point for the playground.
## Exports loadAndRender() callable from JS via Module.ccall.

import std/[json, tables, strutils]
import ../src/lua55/sandbox
import ../src/matchstickpkg/types
import ../src/matchstickpkg/build
import ../src/matchstickpkg/emit_text
import ../src/matchstickpkg/emit_json
import ../src/matchstickpkg/validate
import ../src/matchstickpkg/sysctl

const
  maxPlaygroundBytes = 64 * 1024
  playgroundInstructionLimit = 2_000_000
  playgroundMemoryLimit = 32 * 1024 * 1024  # 32 MB

# Persistent buffer so the returned cstring stays alive after loadAndRender returns
# (avoiding use-after-free under ORC when returning a temporary string as cstring).
var lastResult: string

proc returnJson(j: JsonNode): cstring =
  lastResult = $j
  return cstring(lastResult)

proc loadAndRender(luaCode: cstring, format: cstring): cstring {.exportc, cdecl.} =
  let code = $luaCode
  let fmt = $format

  if code.len > maxPlaygroundBytes:
    return returnJson(%*{"error": "config is too large for the playground"})

  let luaRes = runString(code, "playground.lua",
                         playgroundInstructionLimit, playgroundMemoryLimit)
  if luaRes.error != "":
    return returnJson(%*{"error": luaRes.error})

  let state = luaRes.state
  let msgs = validate(state)
  var warnings: seq[string]
  var errors: seq[string]
  for m in msgs:
    if m.severity == svError:
      errors.add "error: " & m.msg
      warnings.add "error: " & m.msg
    else:
      warnings.add "warning: " & m.msg

  if errors.len > 0 and fmt != "check":
    var resp = %*{"error": errors.join("\n")}
    if warnings.len > 0:
      resp["warnings"] = %warnings
    return returnJson(resp)

  try:
    let output = case fmt
      of "json":
        emitJson(buildRuleset(state))
      of "sysctl":
        formatSysctls(deriveSysctls(state))
      of "check":
        var lines: seq[string]
        for w in warnings: lines.add w
        lines.add ""
        lines.add "zones:      " & $state.zones.len
        lines.add "hosts:      " & $state.hosts.len
        lines.add "services:   " & $state.services.len
        lines.add "policies:   " & $state.policies.len
        lines.add "rules:      " & $state.rules.len
        lines.add "sysctls:    " & $deriveSysctls(state).entries.len
        lines.add(if errors.len > 0: "\nFAIL" else: "\nok")
        lines.join("\n")
      else:
        emitText(buildRuleset(state))

    var resp = %*{"output": output}
    if warnings.len > 0:
      resp["warnings"] = %warnings
    return returnJson(resp)
  except CatchableError as e:
    return returnJson(%*{"error": e.msg})
