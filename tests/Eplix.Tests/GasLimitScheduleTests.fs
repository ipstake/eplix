/// GAS_LIMIT_SCHEDULE (EIP-8261): the built-in networks and a chain config file carry it, and it
/// is the default gas limit of a duty by the duty's epoch. An explicit gas limit wins at every
/// level, and mainnet, which publishes no entry, keeps its gas limits.
module Eplix.Tests.GasLimitScheduleTests

open System
open System.IO
open System.Text
open System.Text.Json
open System.Threading
open Expecto
open Eplix
open Eplix.Beacon
open Eplix.BuilderLegacy
open Eplix.Backend.Tee
open Eplix.Keymanager
open Eplix.Tests.TestUtil
open Eplix.Tests.FakeBeaconNode
open Eplix.Tests.SchedulerTests
open Eplix.Tests.VcHarness

let private scheduleOf (entries: (Epoch * uint64) list) =
    match GasLimitSchedule.ofEntries entries with
    | Ok s -> s
    | Error e -> failwith e

let private okOf (r: Result<'T, string>) =
    match r with
    | Ok x -> x
    | Error e -> failtestf "expected Ok, got: %s" e

let private errorOf (r: Result<'T, string>) =
    match r with
    | Error e -> e
    | Ok _ -> failtest "expected an error"

let private entriesOf (s: GasLimitSchedule) = [ for struct (e, g) in s.Entries -> e, g ]

/// Two entries, as Lighthouse's tests use: 70M from epoch 10 and 80M from epoch 20.
let private twoEntries = scheduleOf [ 10UL, 70_000_000UL; 20UL, 80_000_000UL ]

let private defaultsWith (schedule: GasLimitSchedule) : KeyDefaults =
    {
        FeeRecipient = ValueSome feeHex
        Graffiti = "eplix"
        GasLimit = Config.DefaultGasLimit
        GasLimitSchedule = schedule
    }

/// The core config of a JSON text in a new directory, which `files` fills first.
let private configOf (files: (string * string) list) (json: string) =
    let dir = tempDir ()

    for name, text in files do
        File.WriteAllText(Path.Combine(dir, name), text)

    match Config.parse json dir [] with
    | Ok c -> c
    | Error es -> failtestf "%A" es

let private defaultsOfConfig files json = okOf (KeyDefaults.ofConfig (configOf files json))

let private networkJson (network: string) (more: string) =
    $$"""{ "network": "{{network}}", "beacon_node": "http://bn.test", "data_dir": "data"{{more}} }"""

let private fileJson (more: string) =
    $$"""{ "chain_config": "chain.yaml", "beacon_node": "http://bn.test", "data_dir": "data"{{more}} }"""

/// The fake chain's config.yaml with Gloas at epoch 1 and `schedule` appended.
let private chainYaml (schedule: string) = configYamlGloas secondsPerSlot slotsPerEpoch 1UL + schedule

let private blockSchedule =
    "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 2\n    GAS_LIMIT: 70000000\n  - EPOCH: 5  # later\n    GAS_LIMIT: 80000000\n"

let private epochs = [ 0UL; 1UL; 411_392UL; 500_000UL; 10_000_000UL; UInt64.MaxValue ]

let private unitTests =
    testList
        "defaults"
        [
            test "the schedule acts as the default" {
                let d = defaultsWith twoEntries
                Expect.equal (d.GasLimitFor(ValueNone, 10UL)) 70_000_000UL "at the first entry"
                Expect.equal (d.GasLimitFor(ValueNone, 19UL)) 70_000_000UL "until the next entry"
                Expect.equal (d.GasLimitFor(ValueNone, 20UL)) 80_000_000UL "at the next entry"
                Expect.equal (d.GasLimitFor(ValueNone, UInt64.MaxValue)) 80_000_000UL "the last entry stays"
                Expect.equal (twoEntries.At 15UL) (ValueSome 70_000_000UL) "the last entry at or before the epoch"
            }
            test "it is inactive before the first entry" {
                let d = defaultsWith twoEntries
                Expect.equal (twoEntries.At 9UL) ValueNone "no entry yet"
                Expect.equal (d.GasLimitFor(ValueNone, 0UL)) Config.DefaultGasLimit "epoch 0"
                Expect.equal (d.GasLimitFor(ValueNone, 9UL)) Config.DefaultGasLimit "the epoch before the entry"
                Expect.equal Config.DefaultGasLimit 60_000_000UL "the default is 60,000,000"
            }
            test "entries in any order give the same schedule" {
                let s = scheduleOf [ 20UL, 80_000_000UL; 10UL, 70_000_000UL ]
                Expect.equal (entriesOf s) (entriesOf twoEntries) "ascending epochs"
            }
            test "an explicit value overrides the schedule" {
                let d = defaultsWith twoEntries

                for e in [ 0UL; 10UL; 25UL ] do
                    Expect.equal (d.GasLimitFor(ValueSome 45_000_000UL, e)) 45_000_000UL $"the key's own value at {e}"
                // gas_limit in the config is explicit too: the schedule of the chain is not used.
                let c =
                    defaultsOfConfig [ "chain.yaml", chainYaml blockSchedule ] (fileJson """, "gas_limit": 45000000""")

                for e in [ 0UL; 2UL; 5UL; 1000UL ] do
                    Expect.equal (c.GasLimitFor(ValueNone, e)) 45_000_000UL $"the config's gas_limit at {e}"
                    Expect.equal (c.GasLimitFor(ValueSome 36_000_000UL, e)) 36_000_000UL $"a key's own over both at {e}"

                let h = defaultsOfConfig [] (networkJson "hoodi" """, "gas_limit": 45000000""")
                Expect.equal (h.GasLimitFor(ValueNone, 143_616UL)) 45_000_000UL "hoodi with gas_limit set"
            }
            test "a duplicate epoch and a gas limit of 0 are errors" {
                Expect.stringContains
                    (errorOf (GasLimitSchedule.ofEntries [ 10UL, 70_000_000UL; 10UL, 80_000_000UL ]))
                    "epoch 10"
                    "names the epoch"

                Expect.stringContains (errorOf (GasLimitSchedule.ofEntries [ 10UL, 0UL ])) "above 0" "no zero"
            }
        ]

let private fileSchedule (yaml: string) =
    let dir = tempDir ()
    let path = Path.Combine(dir, "chain.yaml")
    File.WriteAllText(path, yaml)
    (ChainSource.File path).GasLimitSchedule

let private chainConfigTests =
    testList
        "chain config"
        [
            test "a chain config file with a schedule" {
                let s = okOf (fileSchedule (chainYaml blockSchedule))
                Expect.equal (entriesOf s) [ 2UL, 70_000_000UL; 5UL, 80_000_000UL ] "both entries"
                let d = defaultsOfConfig [ "chain.yaml", chainYaml blockSchedule ] (fileJson "")
                Expect.equal (d.GasLimitFor(ValueNone, 1UL)) 60_000_000UL "before the first entry"
                Expect.equal (d.GasLimitFor(ValueNone, 2UL)) 70_000_000UL "the first entry"
                Expect.equal (d.GasLimitFor(ValueNone, 5UL)) 80_000_000UL "the second entry"
            }
            test "a chain config file without a schedule" {
                for yaml in [ chainYaml ""; chainYaml "GAS_LIMIT_SCHEDULE: []\n" ] do
                    Expect.isEmpty (entriesOf (okOf (fileSchedule yaml))) "no entries"
                    let d = defaultsOfConfig [ "chain.yaml", yaml ] (fileJson "")

                    for e in epochs do
                        Expect.equal (d.GasLimitFor(ValueNone, e)) 60_000_000UL $"the default at {e}"
            }
            test "the schedule in other YAML shapes" {
                let want = [ 2UL, 70_000_000UL; 5UL, 80_000_000UL ]

                for text in
                    [
                        "GAS_LIMIT_SCHEDULE: [{EPOCH: 2, GAS_LIMIT: 70000000}, {EPOCH: 5, GAS_LIMIT: 80000000}]\n"
                        "GAS_LIMIT_SCHEDULE:\n- GAS_LIMIT: '80000000'\n  EPOCH: \"5\"\n- EPOCH: 2\n  GAS_LIMIT: 70000000\nNEXT_KEY: 1\n"
                        "GAS_LIMIT_SCHEDULE:\r\n  - EPOCH: 2\r\n    GAS_LIMIT: 70000000\r\n\r\n  - EPOCH: 5\r\n    GAS_LIMIT: 80000000\r\n"
                    ] do
                    Expect.equal (entriesOf (okOf (GasLimitSchedule.parseYaml text))) want text
            }
            test "a schedule that cannot be read fails, and so does the start" {
                for text, part in
                    [
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 2\n", "GAS_LIMIT"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: two\n    GAS_LIMIT: 70000000\n", "two"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 2\n    GAS_LIMIT: 0\n", "above 0"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 2\n    GAS_LIMIT: 1\n  - EPOCH: 2\n    GAS_LIMIT: 2\n",
                        "epoch 2"
                        "GAS_LIMIT_SCHEDULE: 70000000\n", "GAS_LIMIT_SCHEDULE"
                        "GAS_LIMIT_SCHEDULE: []\nGAS_LIMIT_SCHEDULE: []\n", "twice"
                    ] do
                    Expect.stringContains (errorOf (GasLimitSchedule.parseYaml text)) part text
                // The schedule applies from the Gloas fork (epoch 1 here): an earlier entry is refused.
                let early = "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 0\n    GAS_LIMIT: 70000000\n"
                Expect.stringContains (errorOf (fileSchedule (chainYaml early))) "Gloas" "before the fork"

                let noGloas = configYaml secondsPerSlot slotsPerEpoch + blockSchedule
                Expect.stringContains (errorOf (fileSchedule noGloas)) "Gloas" "the chain schedules no Gloas"

                let c = configOf [ "chain.yaml", chainYaml early ] (fileJson "")
                Expect.stringContains (errorOf (KeyDefaults.ofConfig c)) "GAS_LIMIT_SCHEDULE" "names the key"
            }
            test "the key is read as the flat parser reads keys, or the file is refused" {
                let entry = "\n  - EPOCH: 2\n    GAS_LIMIT: 70000000\n"
                // A space before the colon: the flat parser trims the key, and so does this one.
                let spaced = "GAS_LIMIT_SCHEDULE :" + entry
                Expect.equal (entriesOf (okOf (GasLimitSchedule.parseYaml spaced))) [ 2UL, 70_000_000UL ] "trimmed"

                Expect.equal
                    ((ChainSpec.parseConfigYaml (chainYaml spaced)).TryFind GasLimitSchedule.Key)
                    (Some "2:70000000")
                    "in the pinned values too"
                // A quoted or indented key is no top-level key for the flat parser: refused, not skipped.
                for text in
                    [
                        "\"GAS_LIMIT_SCHEDULE\":" + entry
                        "'GAS_LIMIT_SCHEDULE': []\n"
                        "  GAS_LIMIT_SCHEDULE:" + entry
                        "\tGAS_LIMIT_SCHEDULE : []\n"
                    ] do
                    Expect.stringContains (errorOf (GasLimitSchedule.parseYaml text)) "top-level" text
                    Expect.stringContains (errorOf (fileSchedule (chainYaml text))) "GAS_LIMIT_SCHEDULE" text
                    let c = configOf [ "chain.yaml", chainYaml text ] (fileJson "")
                    Expect.stringContains (errorOf (KeyDefaults.ofConfig c)) "top-level" "the start fails"
            }
            test "each entry must hold exactly EPOCH and GAS_LIMIT" {
                for text in
                    [
                        "GAS_LIMIT_SCHEDULE: [{EPOCH: 1}, {GAS_LIMIT: 2}]\n"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 1\n  - GAS_LIMIT: 2\n"
                        "GAS_LIMIT_SCHEDULE: [{EPOCH: 1, GAS_LIMIT: 2, EPOCH: 3}]\n"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 1\n    GAS_LIMIT: 2\n    GAS_LIMIT: 3\n"
                        "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 1\n    GAS_LIMIT: 2\n    EPOCH: 3\n    GAS_LIMIT: 4\n"
                        "GAS_LIMIT_SCHEDULE:\n  EPOCH: 1\n  GAS_LIMIT: 2\n"
                    ] do
                    Expect.stringContains
                        (errorOf (GasLimitSchedule.parseYaml text))
                        "each with EPOCH and GAS_LIMIT"
                        text
            }
            test "hoodi and sepolia carry their published entry, mainnet none" {
                let of' name = entriesOf (okOf (ChainSource.Network name).GasLimitSchedule)
                Expect.equal (of' "hoodi") [ 143_616UL, 200_000_000UL ] "eth-clients/hoodi 615af5e5"
                Expect.equal (of' "sepolia") [ 353_024UL, 200_000_000UL ] "eth-clients/sepolia 7b1b9d95"
                Expect.isEmpty (of' "mainnet") "consensus-specs mainnet.yaml: GAS_LIMIT_SCHEDULE: []"
                let d = defaultsOfConfig [] (networkJson "hoodi" "")
                Expect.equal (d.GasLimitFor(ValueNone, 143_615UL)) 60_000_000UL "hoodi before Gloas"
                Expect.equal (d.GasLimitFor(ValueNone, 143_616UL)) 200_000_000UL "hoodi from Gloas"
            }
            test "each built-in schedule is the one of its pinned published config" {
                let dir = Path.Combine(fixtures, "networks")

                for f in Directory.GetFiles(dir, "*.yaml") do
                    let name = Path.GetFileName(f).Split('.')[0]
                    let published = okOf (GasLimitSchedule.parseYaml (File.ReadAllText f))
                    let builtIn = okOf (ChainSource.Network name).GasLimitSchedule
                    Expect.equal (entriesOf builtIn) (entriesOf published) (Path.GetFileName f)

                let hoodi = File.ReadAllText(Path.Combine(dir, "hoodi.eth-clients-615af5e5.yaml"))
                Expect.isNonEmpty (entriesOf (okOf (GasLimitSchedule.parseYaml hoodi))) "the hoodi file has an entry"
            }
            test "mainnet stays unchanged: the gas limits of a mainnet config are today's at every epoch" {
                // Until v0.1.1 the gas limit of a key was its own value, else the config's
                // gas_limit, else 60,000,000, whatever the epoch.
                for more, configGas in [ "", 60_000_000UL; """, "gas_limit": 45000000""", 45_000_000UL ] do
                    let d = defaultsOfConfig [] (networkJson "mainnet" more)
                    Expect.isEmpty (entriesOf d.GasLimitSchedule) "no schedule"
                    Expect.equal d.GasLimit configGas "the fixed default"

                    for e in epochs do
                        Expect.equal (d.GasLimitAt e) configGas $"the default at epoch {e}"

                        for own in [ ValueNone; ValueSome 36_000_000UL ] do
                            Expect.equal (d.GasLimitFor(own, e)) (defaultValueArg own configGas) $"a key at epoch {e}"
            }
        ]

let private specJson (schedule: string) =
    """{"data":{"CONFIG_NAME":"fake","BLOB_SCHEDULE":[{"EPOCH":"3","MAX_BLOBS_PER_BLOCK":"15"}]"""
    + schedule
    + "}}"

let private decodeSpec (json: string) =
    use d = JsonDocument.Parse json
    Decoders.spec d.RootElement

/// checkChain for a node that reports the fake chain's values and `more`, against a pinned
/// file with `schedule`.
let private checkNode (schedule: string) (more: (string * string) list) =
    let values = Map.ofList (specValuesGloas secondsPerSlot slotsPerEpoch 1UL @ more)
    let pinned = ChainSpec.parseConfigYaml (chainYaml schedule)

    let genesis: Genesis =
        {
            GenesisTime = genesisTime
            GenesisValidatorsRoot = gvr
            GenesisForkVersion = (ForkVersion.TryParse "0x00000001").Value
        }

    let now = DateTimeOffset.FromUnixTimeSeconds(int64 genesisTime) + TimeSpan.FromSeconds 1.0
    Runner.checkChain "node" genesis values pinned AnchorPin.none now

let private nodeTests =
    testList
        "beacon node spec"
        [
            test "the spec decoder keeps GAS_LIMIT_SCHEDULE as one value" {
                let m =
                    decodeSpec (
                        specJson
                            ""","GAS_LIMIT_SCHEDULE":[{"EPOCH":"5","GAS_LIMIT":"80000000"},{"EPOCH":"2","GAS_LIMIT":"70000000"}]"""
                    )

                Expect.equal (m.TryFind GasLimitSchedule.Key) (Some "2:70000000,5:80000000") "ascending, as text"
                Expect.isFalse (m.ContainsKey "BLOB_SCHEDULE") "other nested values are still skipped"

                Expect.equal
                    ((decodeSpec (specJson ""","GAS_LIMIT_SCHEDULE":[]""")).TryFind GasLimitSchedule.Key)
                    (Some "")
                    "an empty list"

                Expect.isFalse ((decodeSpec (specJson "")).ContainsKey GasLimitSchedule.Key) "a node without it"
                // A value the decoder cannot read counts as not reported.
                for bad in [ "\"x\""; "[1]"; """[{"EPOCH":"2"}]"""; """[{"EPOCH":"x","GAS_LIMIT":"1"}]""" ] do
                    let m = decodeSpec (specJson (""","GAS_LIMIT_SCHEDULE":""" + bad))
                    Expect.isFalse (m.ContainsKey GasLimitSchedule.Key) bad
            }
            test "the pinned values carry the schedule of the file" {
                let p = ChainSpec.parseConfigYaml (chainYaml blockSchedule)
                Expect.equal (p.TryFind GasLimitSchedule.Key) (Some "2:70000000,5:80000000") "as text"
                let m = ChainSpec.parseConfigYaml (Networks.configYaml "mainnet").Value
                Expect.equal (m.TryFind GasLimitSchedule.Key) None "mainnet's built-in config lists none"
                let e = ChainSpec.parseConfigYaml (chainYaml "GAS_LIMIT_SCHEDULE: []\n")
                Expect.equal (e.TryFind GasLimitSchedule.Key) (Some "") "an empty list"
            }
            test "a node that does not report the schedule passes the start check" {
                let c = okOf (checkNode blockSchedule [])
                Expect.isEmpty c.Warnings "no warning"
            }
            test "a node that reports the pinned schedule passes without a warning" {
                let c = okOf (checkNode blockSchedule [ GasLimitSchedule.Key, "2:70000000,5:80000000" ])
                Expect.isEmpty c.Warnings "no warning"
                let c = okOf (checkNode "GAS_LIMIT_SCHEDULE: []\n" [ GasLimitSchedule.Key, "" ])
                Expect.isEmpty c.Warnings "both empty"
            }
            test "a node that reports another schedule passes with a warning" {
                for pinnedText, nodeText in
                    [
                        blockSchedule, "2:90000000"
                        blockSchedule, ""
                        "", "2:90000000"
                        "GAS_LIMIT_SCHEDULE: []\n", "2:90000000"
                    ] do
                    let c = okOf (checkNode pinnedText [ GasLimitSchedule.Key, nodeText ])
                    Expect.equal c.Warnings.Length 1 $"one warning for {nodeText}"
                    Expect.stringContains c.Warnings.Head "GAS_LIMIT_SCHEDULE" "names the key"
                    Expect.stringContains c.Warnings.Head "gas_limit" "says what to set"
            }
        ]

let private registration: ValidatorRegistration =
    {
        FeeRecipient = hex feeHex
        GasLimit = 200_000_000UL
        Timestamp = 1_700_000_100UL
        PubKey = pubkeyOf 1
    }

let private preferences: ProposerPreferences =
    {
        DependentRoot = Root.Zero
        ProposalSlot = 17UL
        ValidatorIndex = 4UL
        FeeRecipient = hex feeHex
        TargetGasLimit = 200_000_000UL
    }

let private teeTests =
    testList
        "tee bounds"
        [
            test "a gas limit outside the signer's bounds: the refusal says what to change" {
                let refusal: Wire.Refusal =
                    {
                        Code = Wire.Status.PolicyGasLimit
                        Detail = ""
                    }

                // The worst case must fit a group member's log line (Threshold.MaxReason): a
                // runner name of 32 characters and a gas limit of 20 digits.
                let longName = String('r', 32)
                let big = UInt64.MaxValue

                for runner, gas in [ "r1", 200_000_000UL; "hoodi-gcp-1", 200_000_000UL; longName, big ] do
                    for duty in
                        [
                            Duty.ValidatorRegistration { registration with GasLimit = gas }
                            Duty.ProposerPreferences
                                { preferences with
                                    TargetGasLimit = gas
                                }
                        ] do
                        match Mapping.toOutcome runner duty refusal with
                        | Refused(PolicyDenied why) ->
                            Expect.stringContains why $"{runner}: SC_ERR_POLICY_GAS_LIMIT" "the runner and the code"
                            Expect.stringContains why (string gas) "the gas limit asked for"
                            Expect.stringContains why "builder_gas_limit_min" "the lower bound's name"
                            Expect.stringContains why "builder_gas_limit_max" "the upper bound's name"
                            Expect.stringContains why "set gas_limit" "what the operator can set"
                            Expect.stringContains why "locked setup" "the other way out"
                            Expect.isLessThanOrEqual why.Length Threshold.MaxReason $"{why.Length} characters"
                            Expect.equal (Threshold.cleanReason why) why "a group member's log line is not cut"
                        | o -> failtestf "%s" o.Describe
            }
        ]

let private sentPreferences (h: Harness) =
    postsOf h.Node "proposer_preferences"
    |> List.collect jsonItems
    |> List.map (fun x ->
        Codec.proposerPreferencesOf (SszJson.read Schemas.Gloas.proposerPreferences (x.GetProperty "message")))

/// Gloas at epoch 2, 70M scheduled from epoch 3. The preferences for the slots of epoch 3 are
/// signed while the clock is in epoch 2 and carry the value of epoch 3.
let private preferencesUseTheDutyEpoch () =
    task {
        let h = gloasHarness 2UL
        addValidators [ h.Node ] 8
        h.Node.Proposals[17UL] <- 4UL
        h.Node.Proposals[26UL] <- 5UL
        h.Node.Proposals[27UL] <- 6UL

        let vc =
            startVc
                h
                { defaults with
                    GasLimitSchedule = scheduleOf [ 3UL, 70_000_000UL ]
                }

        vc.Registry.SetSettings(
            pubkeyOf 6,
            fun s ->
                { s with
                    GasLimit = ValueSome 45_000_000UL
                }
        )

        let has slot = sentPreferences h |> List.exists (fun p -> p.ProposalSlot = slot)
        do! h.RunSlots(0UL, 10UL)
        do! waitUntil vc "the preferences for slot 17" (fun () -> has 17UL)
        do! h.RunSlots(11UL, 16UL)
        do! waitUntil vc "the preferences for epoch 3" (fun () -> has 26UL && has 27UL)
        let clockEpoch = h.Clock.CurrentSlot |> ValueOption.map h.Spec.EpochOf
        do! vc.Stop()
        Expect.equal clockEpoch (ValueSome 2UL) "the clock is in epoch 2, before the entry"
        let gas slot = (sentPreferences h |> List.find (fun p -> p.ProposalSlot = slot)).TargetGasLimit
        Expect.equal (gas 17UL) 60_000_000UL "a slot of epoch 2: before the first entry"
        Expect.equal (gas 26UL) 70_000_000UL "a slot of epoch 3: the entry's value, not the clock's"
        Expect.equal (gas 27UL) 45_000_000UL "the key's own gas limit wins"
    }

/// The (key, gas limit) pairs of one register_validator body.
let private registered (body: string) =
    [
        for x in jsonItems body ->
            let m = x.GetProperty "message"
            m.GetProperty("pubkey").GetString(), UInt64.Parse(nonNull (m.GetProperty("gas_limit").GetString()))
    ]
    |> Map.ofList

/// Registrations carry the gas limit of the epoch they are sent in. Real chains have no entry
/// before Gloas, where registrations end; the schedule here is set past that check.
let private registrationsUseTheCurrentEpoch () =
    task {
        let h = harness ()
        addValidators [ h.Node ] 2

        let legacy (core: CoreServices) =
            let on =
                { LegacyBuilderModule.Settings.Default with
                    Enabled = true
                }

            LegacyBuilderModule.Registrations(core, on).Extension

        let vc =
            startVc
                h
                { defaults with
                    Keys = [ 0; 1 ]
                    Extensions = [ legacy ]
                    GasLimitSchedule = scheduleOf [ 1UL, 70_000_000UL ]
                }

        vc.Registry.SetSettings(
            pubkeyOf 1,
            fun s ->
                { s with
                    GasLimit = ValueSome 45_000_000UL
                }
        )

        do! h.RunSlots(0UL, 1UL)
        do! waitUntil vc "the epoch 0 registrations" (fun () -> h.Node.Registrations.Count = 1)
        do! h.RunSlots(2UL, 9UL)
        do! waitUntil vc "the epoch 1 registrations" (fun () -> h.Node.Registrations.Count = 2)
        do! vc.Stop()
        let bodies = List.ofSeq h.Node.Registrations
        let first, second = registered bodies[0], registered bodies[1]
        Expect.equal first[(pubkeyOf 0).Hex] 60_000_000UL "epoch 0: before the first entry"
        Expect.equal second[(pubkeyOf 0).Hex] 70_000_000UL "epoch 1: the entry's value, signed again"
        Expect.equal second[(pubkeyOf 1).Hex] 45_000_000UL "the key's own gas limit wins"
    }

/// GET gas_limit of the keymanager API: the value in use now, the key's own when it has one.
let private keymanagerShowsTheValueInUse () =
    task {
        let h = harness ()

        let vc =
            startVc
                h
                { defaults with
                    Keys = [ 0; 1 ]
                    GasLimitSchedule = scheduleOf [ 1UL, 70_000_000UL ]
                }

        do! vc.Stop()

        let ctx: KeymanagerApi.Context =
            {
                Core = vc.Core
                Token = "t"
                SaveSettings = ignore
            }

        let get (i: int) =
            task {
                let req: KeymanagerApi.Request =
                    {
                        Method = "GET"
                        Path = $"/eth/v1/validator/{(pubkeyOf i).Hex}/gas_limit"
                        Query = Map.empty
                        Authorization = "Bearer t"
                        Body = [||]
                    }

                let! r = KeymanagerApi.handle ctx req CancellationToken.None
                Expect.equal r.Status 200 (Encoding.UTF8.GetString r.Body)
                use d = JsonDocument.Parse(ReadOnlyMemory r.Body)
                return d.RootElement.GetProperty("data").GetProperty("gas_limit").GetString()
            }

        let! g = get 0
        Expect.equal g "60000000" "epoch 0: the default before the first entry"

        vc.Registry.SetSettings(
            pubkeyOf 1,
            fun s ->
                { s with
                    GasLimit = ValueSome 45_000_000UL
                }
        )

        advanceTo h (h.Clock.SlotStart 8UL + TimeSpan.FromSeconds 1.0)
        let! g = get 0
        Expect.equal g "70000000" "epoch 1: the scheduled value"
        let! g = get 1
        Expect.equal g "45000000" "the key's own gas limit"
    }

[<Tests>]
let tests =
    testList
        "gas limit schedule"
        [
            unitTests
            chainConfigTests
            nodeTests
            teeTests
            testSequenced
            <| testList
                "duties"
                [
                    testT "preferences use the duty's epoch, not the wall clock" preferencesUseTheDutyEpoch
                    testT "registrations use the epoch they are sent in" registrationsUseTheCurrentEpoch
                    testT "the keymanager API shows the gas limit in use" keymanagerShowsTheValueInUse
                ]
        ]
