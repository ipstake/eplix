/// The built-in mainnet network across the epochs its published config schedules: the attester
/// slashing rule of EIP-8560 (501248) and Gloas (505600). The whole VC runs through Runner on
/// `"network": "mainnet"`, with fake beacon nodes that get their fork release one at a time.
module Eplix.Tests.MainnetForkTests

open System
open System.IO
open System.Net.Http
open System.Threading
open System.Threading.Tasks
open Expecto
open Microsoft.Extensions.Time.Testing
open Eplix
open Eplix.Backend.Local
open Eplix.Beacon
open Eplix.Tests.TestUtil
open Eplix.Tests.FakeBeaconNode
open Eplix.Tests.SchedulerTests
open Eplix.Tests.RunnerTests
open Eplix.Tests.NodeLossTests
open Eplix.Tests.VcHarness

/// Written out, not read from the built-in config: consensus-specs v1.7.3 and eth-clients/mainnet
/// 8b2c59b, configs of mainnet.
let private forkEpoch = 505_600UL

let private slashingsDisabledEpoch = 501_248UL
let private farFuture = string UInt64.MaxValue
let private anchor = (Networks.anchor "mainnet").Value
let private pinned = (ChainSource.Network "mainnet").Pinned

/// The spec of a node release from before the fork got its epoch, and of one with both epochs.
let private oldSpec = pinned |> Map.remove GasLimitSchedule.Key |> Map.add "GLOAS_FORK_EPOCH" farFuture

let private newSpec =
    oldSpec
    |> Map.add "GLOAS_FORK_EPOCH" (string forkEpoch)
    |> Map.add "ATTESTER_SLASHINGS_DISABLED_EPOCH" (string slashingsDisabledEpoch)

let private upgrade (n: FakeBeaconNode) =
    n.SpecOverride <- Map.toList newSpec
    n.GloasEpoch <- forkEpoch

type private Mainnet =
    {
        H: Harness
        Nodes: FakeBeaconNode list
        Run: Task<Result<unit, string>>
        Set: Task<BeaconNodes>
        Lines: Collections.Concurrent.ConcurrentQueue<string>
        Cts: CancellationTokenSource
    }

    member m.Log = String.Join("\n", m.Lines)

    member m.InUse = [ for b in m.Set.Result.Nodes -> m.Set.Result.InUse b ]

    member m.Errors = m.Lines |> Seq.filter (fun l -> l.StartsWith "ERROR") |> List.ofSeq

    /// Polls in real time (the fake clock stands still), 20 s at most.
    member m.Until (what: string) (cond: unit -> bool) =
        task {
            let sw = Diagnostics.Stopwatch.StartNew()

            while not (cond ()) && sw.Elapsed < TimeSpan.FromSeconds 20.0 do
                do! Task.Delay 10

            Expect.isTrue (cond ()) $"timed out waiting for {what}; log:\n{m.Log}"
        }

    /// Runs the slots; a VC that stops meanwhile fails the test with its error.
    member m.Slots(first: Slot, last: Slot) =
        task {
            let slots = m.H.RunSlots(first, last)
            let! _ = Task.WhenAny(slots, m.Run)

            if m.Run.IsCompleted then
                failtestf "the VC stopped: %A; log:\n%s" m.Run.Result m.Log

            do! slots
        }

    member m.Stop() =
        task {
            m.Cts.Cancel()
            let! r = m.Run
            Expect.isOk r $"stopped by the test only; log:\n{m.Log}"
        }

/// Starts the VC at `epoch` with keys 0 to 3 (attesting in slots 0 to 3 of each epoch) over
/// three nodes, a majority of 2, of which `upgraded` have the fork release. `prepare` sets up each
/// node before the VC asks it for duties.
let private startAt (epoch: Epoch) (upgraded: int) (prepare: FakeBeaconNode -> unit) =
    let spec =
        match ChainSpec.parse newSpec with
        | Ok s -> s
        | Error e -> failwith e

    let genesis = DateTimeOffset.FromUnixTimeSeconds(int64 anchor.GenesisTime)

    let time =
        FakeTimeProvider(genesis + spec.SlotDuration * float (epoch * 32UL) + TimeSpan.FromSeconds 0.5)

    let nodes =
        [
            for i in 0..2 ->
                let n = new FakeBeaconNode(anchor.GenesisTime, 12, 32, "mainnet")
                n.GenesisValidatorsRoot <- anchor.GenesisValidatorsRoot
                n.GenesisForkVersion <- pinned["GENESIS_FORK_VERSION"]
                n.SpecOverride <- Map.toList oldSpec
                n.NodeNow <- Some(fun () -> time.GetUtcNow())
                addValidators [ n ] 4
                prepare n

                if i < upgraded then
                    upgrade n

                n
        ]

    let h =
        {
            Node = nodes.Head
            Time = time
            Spec = spec
            Clock = SlotClock(genesis, spec.SlotDuration, spec.SlotsPerEpoch, time)
            Waiter = SlotWaiter()
        }

    let config, modules =
        configWith
            true
            (localVcDir "")
            3
            2
            "\"network\": \"mainnet\", \"fee_recipient\": \"0x00000000000000000000000000000000000000aa\""

    // Keys with an empty record sign from the first epoch.
    match DataDir.Acquire(config.DataDir, Log.none) with
    | Error e -> failwith e
    | Ok dir ->
        use _ = dir

        match Slashing.SlashingDb.Open(new Slashing.FileMarkFile(dir.SlashingDbPath), anchor.GenesisValidatorsRoot) with
        | Error e -> failwith e
        | Ok db ->
            use _ = db

            db.RegisterKeys [ for i in 0..3 -> pubkeyOf i, Slashing.KeyOrigin.StartedEmpty ] |> ignore

    let log, lines = Log.memory ()
    let set = TaskCompletionSource<BeaconNodes>()
    let cts = new CancellationTokenSource()

    {
        H = h
        Nodes = nodes
        Run =
            Runner.run
                (optionsFor h nodes config modules log (fun core _ -> set.TrySetResult core.Nodes |> ignore))
                cts.Token
        Set = set.Task
        Lines = lines
        Cts = cts
    }

/// The attestations every node got, once per validator and slot.
let private votes (m: Mainnet) =
    m.Nodes
    |> List.collect (fun n -> List.ofSeq n.Submissions)
    |> List.distinctBy (fun s -> s.AttesterIndex, s.Slot)

let private votesIn (m: Mainnet) (epoch: Epoch) = votes m |> List.filter (fun s -> s.Slot / 32UL = epoch)

/// The consensus versions of the published blocks. The VC sends a block to every node: once per block.
let private published (m: Mainnet) =
    m.Nodes
    |> List.collect (fun n -> [ for v, _, bytes in n.Published -> v, bytes ])
    |> List.distinct
    |> List.map fst

let private envelopes (m: Mainnet) =
    m.Nodes
    |> List.collect (fun n -> [ for _, _, bytes in n.PublishedEnvelopes -> bytes ])
    |> List.distinct

let private posted (m: Mainnet) (suffix: string) =
    m.Nodes |> List.collect (fun n -> postsOf n suffix) |> List.collect jsonItems

let private verifies
    (m: Mainnet)
    (index: uint64)
    (domainType: DomainType)
    (epoch: Epoch)
    (root: Root)
    (s: BlsSignature)
    =
    let domain =
        Signing.computeDomain domainType (m.H.Spec.ForkAt epoch).Version anchor.GenesisValidatorsRoot

    verifySig (pubkeyOf (int index)) (Signing.computeSigningRoot root domain) s

[<Tests>]
let tests =
    testSequenced
    <| testList
        "mainnet fork"
        [
            for upgraded in 0..3 do
                testT $"start with {upgraded} of 3 nodes on the fork release: every node is in use" (fun () ->
                    task {
                        let m = startAt 500_000UL upgraded ignore
                        let! first = Task.WhenAny(m.Set :> Task, m.Run, Task.Delay(TimeSpan.FromSeconds 20.0))
                        Expect.isTrue (Object.ReferenceEquals(first, m.Set)) $"started; log:\n{m.Log}"
                        do! m.Until "all three nodes in use" (fun () -> m.InUse = [ true; true; true ])

                        Expect.isEmpty m.Errors "no error"
                        do! m.Stop()
                    })

            // The nodes are upgraded one per epoch while the VC runs, across epoch 501248, from
            // which nodes refuse blocks with attester slashings (EIP-8560). That rule is the
            // node's: the VC attests and proposes as before, and the new key in the node's spec
            // is no reason to drop it.
            testT "nodes upgraded one at a time, across the EIP-8560 epoch: none is dropped" (fun () ->
                task {
                    let start = slashingsDisabledEpoch - 2UL
                    let proposals = [ (start + 1UL) * 32UL + 20UL; slashingsDisabledEpoch * 32UL + 1UL ]

                    let m =
                        startAt start 0 (fun n ->
                            for s in proposals do
                                n.Proposals[s] <- 2UL)

                    for i, n in List.indexed m.Nodes do
                        let first = (start + uint64 i) * 32UL

                        for s in first .. first + 31UL do
                            if s = first + 10UL then
                                upgrade n

                            do! m.Slots(s, s)
                            // The clock stands still until the block is out.
                            let due = proposals |> List.filter (fun p -> p <= s) |> List.length
                            do! m.Until $"the block of slot {s}" (fun () -> (published m).Length = due)

                    do! m.Slots((start + 3UL) * 32UL, (start + 3UL) * 32UL + 4UL)
                    Expect.equal m.InUse [ true; true; true ] $"all in use; log:\n{m.Log}"

                    for e in start .. start + 3UL do
                        Expect.equal (votesIn m e).Length 4 $"every key attests in epoch {e}; log:\n{m.Log}"

                    Expect.equal (published m) [ "fulu"; "fulu" ] "a block before and one after epoch 501248"
                    Expect.isEmpty m.Errors "no error"
                    do! m.Stop()
                })

            // The fork itself, offline: node 0 has the fork release from the start, node 1 gets it
            // two epochs before the limit, node 2 never.
            testT "mainnet crosses Gloas at epoch 505600; a node never upgraded serves until F-2" (fun () ->
                task {
                    let f = forkEpoch
                    let fork = f * 32UL

                    let m =
                        startAt (f - 3UL) 1 (fun n ->
                            n.Proposals[fork - 1UL] <- 1UL
                            n.Proposals[fork] <- 2UL
                            n.PtcSlots[fork] <- [| 3UL |]
                            n.PtcSlots[fork + 40UL] <- [| 0UL |])

                    do! m.Slots((f - 3UL) * 32UL, (f - 3UL) * 32UL + 9UL)
                    upgrade m.Nodes[1]
                    do! m.Slots((f - 3UL) * 32UL + 10UL, (f - 2UL) * 32UL + 30UL)
                    Expect.equal m.InUse [ true; true; true ] $"epoch F-2: all in use; log:\n{m.Log}"
                    do! m.Slots((f - 2UL) * 32UL + 31UL, (f - 1UL) * 32UL + 5UL)
                    do! m.Until "the drop of node 2 at the check for F-1" (fun () -> m.InUse = [ true; true; false ])
                    let blocks () = (published m).Length
                    do! m.Slots((f - 1UL) * 32UL + 6UL, fork - 1UL)
                    do! m.Until "the last Fulu block" (fun () -> blocks () = 1)
                    do! m.Slots(fork, fork)
                    do! m.Until "the first Gloas block" (fun () -> blocks () = 2)

                    do! m.Until "the envelope of the first Gloas block" (fun () -> (envelopes m).Length = 1)

                    let ptc () =
                        posted m "payload_attestations"
                        |> List.map (fun v ->
                            v.GetProperty("validator_index").GetString(),
                            v.GetProperty("data").GetProperty("slot").GetString())
                        |> List.distinct

                    advanceTo m.H (m.H.Clock.SlotStart fork + m.H.Spec.Bps 7100UL)
                    do! m.Until "the PTC vote in the first Gloas slot" (fun () -> (ptc ()).Length = 1)
                    do! m.Slots(fork + 1UL, fork + 40UL)
                    advanceTo m.H (m.H.Clock.SlotStart(fork + 40UL) + m.H.Spec.Bps 7100UL)
                    do! m.Until "the PTC vote in epoch F+1" (fun () -> (ptc ()).Length = 2)
                    do! m.Stop()

                    Expect.equal (published m) [ "fulu"; "gloas" ] "blocks of slots F*32-1 and F*32"
                    Expect.equal (ptc ()) [ "3", string fork; "0", string (fork + 40UL) ] "PTC votes"

                    for e in f - 3UL .. f + 1UL do
                        let vs = votesIn m e
                        Expect.equal vs.Length 4 $"every key attests in epoch {e}; log:\n{m.Log}"

                        for v in vs do
                            Expect.equal v.ConsensusVersion (if e < f then "fulu" else "gloas") $"version in epoch {e}"

                            Expect.isTrue
                                (verifies
                                    m
                                    v.AttesterIndex
                                    m.H.Spec.DomainBeaconAttester
                                    e
                                    (Codec.hashAttestationData v.Data)
                                    v.Signature)
                                $"attestation of slot {v.Slot} under the fork version of epoch {e}"

                    // The preferences for slot F*32, sent in F-1: the scheduled gas limit.
                    let prefs =
                        posted m "proposer_preferences"
                        |> List.map (fun p ->
                            Codec.proposerPreferencesOf (
                                SszJson.read Schemas.Gloas.proposerPreferences (p.GetProperty "message")
                            ),
                            BlsSignature.TryParse(p.GetProperty("signature").GetString()) |> ValueOption.get)

                    Expect.isNonEmpty prefs $"preferences sent; log:\n{m.Log}"

                    for p, s in prefs do
                        Expect.equal p.ProposalSlot fork "for the first Gloas slot"
                        Expect.equal p.TargetGasLimit 200_000_000UL "the gas limit scheduled from the fork"

                        Expect.isTrue
                            (verifies m 2UL m.H.Spec.DomainProposerPreferences f (Codec.hashProposerPreferences p) s)
                            "signed under the Gloas version"

                    match m.Errors with
                    | [ e ] -> Expect.stringContains e "GLOAS_FORK_EPOCH" "the drop of node 2"
                    | es -> failtestf "one error, the drop of node 2; got %A" es
                })
        ]
