# Package
version       = "0.1.0"
author        = "elee1766"
description   = "Lua-based nftables firewall configuration tool"
license       = "AGPL-3.0"
srcDir        = "src"
bin           = @["matchstick"]

# Dependencies
requires "nim >= 2.2.0"

# Tasks
task test, "Run all tests":
  exec "sh scripts/run-tests.sh"

task wasm, "Build WASM playground (requires Emscripten)":
  exec "nim c --cpu:wasm32 -d:emscripten -d:noSystem -d:release " &
    "--cc:clang --clang.exe:emcc --clang.linkerexe:emcc " &
    "--passC:\"-s WASM=1\" " &
    "--passL:\"-s EXPORTED_FUNCTIONS=[_loadAndRender] " &
    "-s EXPORTED_RUNTIME_METHODS=[ccall,cwrap] " &
    "-s ALLOW_MEMORY_GROWTH=1 -s MODULARIZE=1 -s EXPORT_NAME=createMatchstick\" " &
    "-o:site/static/playground.js site/playground.nim"


