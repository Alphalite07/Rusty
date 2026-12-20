;; Hand-written component implementing the rusty:sandbox tool-plugin
;; world, used by rusty-sandbox and rusty-ai tests. describe returns
;; fixed metadata; invoke logs one line and returns a fixed JSON
;; payload, or invalid-input for an empty payload. Canonical-ABI
;; layouts (including result-area return pointers) are manual.
(component
    (core module $Mem
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 1024))
        (func (export "realloc")
            (param i32 i32 i32 i32) (result i32)
            (local $ptr i32)
            global.get $heap
            local.set $ptr
            global.get $heap
            local.get 3
            i32.add
            i32.const 7
            i32.add
            i32.const -8
            i32.and
            global.set $heap
            local.get $ptr))
    (core instance $mem (instantiate $Mem))
    (alias core export $mem "memory" (core memory $memory))
    (alias core export $mem "realloc" (core func $realloc))
    (import "rusty:sandbox/host-log@0.1.0" (instance $hostlog
        (type $level-def (enum "trace" "debug" "info" "warn" "error"))
        (export "level" (type $level (eq $level-def)))
        (export "log" (func
            (param "level" $level)
            (param "message" string)))))
    (alias export $hostlog "log" (func $log-fn))
    (core func $log (canon lower (func $log-fn) (memory $memory)))
    (core module $Core
        (import "env" "memory" (memory 1))
        (import "env" "log" (func $log (param i32 i32 i32)))
        (data (i32.const 100) "echo")
        (data (i32.const 104) "0.1.0")
        (data (i32.const 112) "Echo tool")
        (data (i32.const 124) "{}")
        (data (i32.const 128) "{\"ok\":true}")
        (data (i32.const 144) "application/json")
        (data (i32.const 160) "hello from guest")
        (data (i32.const 176) "empty payload")
        (data (i32.const 200) "\64\00\00\00\04\00\00\00\68\00\00\00\05\00\00\00\70\00\00\00\09\00\00\00\7c\00\00\00\02\00\00\00")
        (func (export "describe") (result i32)
            i32.const 200)
        (func (export "invoke") (param i32 i32 i32 i32) (result i32)
            i32.const 2
            i32.const 160
            i32.const 16
            call $log
            local.get 3
            i32.eqz
            if
                i32.const 240
                i32.const 1
                i32.store8
                i32.const 240
                i32.const 0
                i32.store8 offset=4
                i32.const 240
                i32.const 176
                i32.store offset=8
                i32.const 240
                i32.const 13
                i32.store offset=12
            else
                i32.const 240
                i32.const 0
                i32.store8
                i32.const 240
                i32.const 128
                i32.store offset=4
                i32.const 240
                i32.const 11
                i32.store offset=8
                i32.const 240
                i32.const 144
                i32.store offset=12
                i32.const 240
                i32.const 16
                i32.store offset=16
            end
            i32.const 240))
    (core instance $env
        (export "memory" (memory $memory))
        (export "log" (func $log)))
    (core instance $core (instantiate $Core
        (with "env" (instance $env))))
    (alias core export $core "describe" (core func $describe-core))
    (alias core export $core "invoke" (core func $invoke-core))
    (type $tool-metadata (record
        (field "name" string)
        (field "version" string)
        (field "description" string)
        (field "input-schema-json" string)))
    (type $invocation-request (record
        (field "correlation-id" string)
        (field "payload-json" string)))
    (type $invocation-response (record
        (field "payload-json" string)
        (field "media-type" string)))
    (type $tool-error (variant
        (case "invalid-input" string)
        (case "execution-failed" string)
        (case "unauthorized" string)))
    (func $describe
        (result $tool-metadata)
        (canon lift (core func $describe-core)
            (memory $memory) (realloc $realloc)))
    (func $invoke
        (param "req" $invocation-request)
        (result (result $invocation-response (error $tool-error)))
        (canon lift (core func $invoke-core)
            (memory $memory) (realloc $realloc)))
    (instance $tool
        (export "tool-metadata" (type $tool-metadata))
        (export "invocation-request" (type $invocation-request))
        (export "invocation-response" (type $invocation-response))
        (export "tool-error" (type $tool-error))
        (export "describe" (func $describe))
        (export "invoke" (func $invoke)))
    (export "rusty:sandbox/tool@0.1.0" (instance $tool)))
