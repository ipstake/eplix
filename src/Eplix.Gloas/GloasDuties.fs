/// The Gloas duties: payload timeliness committee (PTC) votes, proposals
/// through produceBlockV4 with the self-built envelope signed and published after the block, and
/// proposer preferences for the proposal slots in the lookahead. Written against consensus-specs
/// v1.7.0-beta.4 (specs/gloas the same as master 065bcd5) and beacon-APIs master 79b9b05; the
/// PTC duties of the fork epoch follow beacon-APIs master cd011c6 (#671, #685).
namespace Eplix.Gloas

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Threading
open System.Threading.Tasks
open Eplix
open Eplix.Beacon

type Settings =
    {
        /// Ask produceBlockV4 to return the self-built envelope and blobs with the block, so any
        /// node can take the publish. False: fetch the envelope from the node that built it.
        IncludePayload: bool
        /// BuilderConfig.min_bid for p2p bids, in Gwei.
        P2pMinBid: uint64
        /// BuilderConfig.builder_boost_factor for p2p bids: 0 prefers the local payload, 100 takes
        /// whichever pays more.
        P2pBuilderBoostFactor: uint64
        /// Sign and submit ProposerPreferences for the proposals in the lookahead.
        ProposerPreferences: bool
    }

    static member Default =
        {
            IncludePayload = true
            P2pMinBid = 0UL
            P2pBuilderBoostFactor = 100UL
            ProposerPreferences = true
        }

/// What the Gloas duties did, for tests and logs.
type GloasEvent =
    | PayloadAttested of slot: Slot * count: int
    | BlockProposed of slot: Slot * root: Root * selfBuilt: bool
    | EnvelopePublished of slot: Slot * root: Root
    | ProposalFailed of slot: Slot * reason: string
    | PreferencesSent of slots: Slot list

/// What the Gloas duties know of the v2 proposer duties of one proposal epoch.
type internal V2Duties =
    {
        /// The scheduler's v1 duties the answer belongs to. The scheduler fetches them again
        /// when the dependent root changes, and a new answer of it starts over.
        For: Duties<ProposerDuty>
        /// The clock's epoch of the last try. A failure or a missing endpoint is forgotten when
        /// it changes; an answer is kept.
        AskedIn: Epoch
        Answer: Duties<ProposerDuty> voption
        /// Every node asked answered 404 or 405: not asked again in AskedIn.
        Missing: bool
        /// Failed tries in AskedIn, and the first slot of the next one.
        Fails: int
        NextTry: Slot
    }

module Gloas =
    /// BUILDER_INDEX_SELF_BUILD (beacon-chain.md).
    let selfBuild = UInt64.MaxValue

    /// The fields of a value, by position (see Schemas.Gloas for the order).
    let internal f (v: Ssz.SszValue) = Codec.fields v

    /// The SignedExecutionPayloadBid of a Gloas BeaconBlock (body field 10).
    let signedBidOf (block: Ssz.SszValue) = (f (f block).[4]).[10]

    /// The bid message of a Gloas BeaconBlock.
    let bidOf (block: Ssz.SszValue) = (f (signedBidOf block)).[0]

    let internal same (a: byte[]) (b: byte[]) = a.AsSpan().SequenceEqual(ReadOnlySpan b)

    type Bid =
        {
            ParentBlockHash: byte[]
            ParentBlockRoot: Root
            BlockHash: byte[]
            PrevRandao: byte[]
            FeeRecipient: byte[]
            GasLimit: uint64
            BuilderIndex: uint64
            Slot: Slot
            Value: uint64
            ExecutionPayment: uint64
        }

    let bid (message: Ssz.SszValue) : Bid =
        let b = f message

        {
            ParentBlockHash = Codec.asBytes b[0]
            ParentBlockRoot = Root.Of(Codec.asBytes b[1])
            BlockHash = Codec.asBytes b[2]
            PrevRandao = Codec.asBytes b[3]
            FeeRecipient = Codec.asBytes b[4]
            GasLimit = Codec.asU b[5]
            BuilderIndex = Codec.asU b[6]
            Slot = Codec.asU b[7]
            Value = Codec.asU b[8]
            ExecutionPayment = Codec.asU b[9]
        }

type GloasDuties(core: CoreServices, settings: Settings) =
    let spec = core.Spec
    let gvr = core.Genesis.GenesisValidatorsRoot
    let clock = core.Clock
    let nodes = core.Nodes
    let registry = core.Registry
    let pipeline = core.Pipeline
    let log = core.Log
    let preset = spec.Preset
    let gate = obj ()
    let ptcDuties = Dictionary<Epoch, Duties<PtcDuty>>()
    /// The registry version each epoch's PTC duties were fetched at. A key that goes active after
    /// the fetch (a doppelganger pass, an import) needs them fetched again, or it has no PTC duties in the next epoch.
    let ptcVersion = Dictionary<Epoch, int64>()
    let staleEpochs = HashSet<Epoch>()
    /// The clock's slot of the last failed PTC duties fetch per epoch: one try per slot, except
    /// the fork epoch's fetch at a slot start (forkPtcTries).
    let ptcFailedAt = Dictionary<Epoch, Slot>()
    // One PTC duties fetch at a time: the epoch preparation and the slot start both ask.
    let ptcGate = new SemaphoreSlim(1, 1)
    let available = Dictionary<Slot, TaskCompletionSource>()
    let preferencesSent = HashSet<struct (Slot * Root)>()
    /// Preferences every node refused with 400, by slot and dependent root: the tries so far
    /// and the first slot of the next one. A 400 may be a gossip IGNORE that passes later (the
    /// dependent block not seen yet, the proposer not known yet), so there are `preferenceTries`.
    let preferencesRefused = Dictionary<struct (Slot * Root), struct (int * Slot)>()
    let preferenceTries = 3
    let preferenceDuties = Dictionary<Epoch, V2Duties>()
    let mutable v2Warned = false
    let missingFeeRecipient = HashSet<PubKey>()
    let events = RecentQueue<GloasEvent>(RecentQueue.Kept)
    // One PrepareEpochs run at a time: the scheduler starts one per slot, and a slow signer must
    // not make two runs sign the same preferences.
    let prepareGate = new SemaphoreSlim(1, 1)

    /// Tries of the fork epoch's PTC duties fetch that a slot start makes within its slot, and
    /// the pause before the second try. Each later pause is twice the one before: the tries
    /// come 0.25, 0.75, 1.75, 3.75 and 7.75 s after the first.
    let forkPtcTries = 6

    let forkPtcPause = TimeSpan.FromMilliseconds 250.0

    let note e = events.Enqueue e

    /// Runs `work` with `g` held. The gate is released once, and only when the wait got it: a
    /// wait that was cancelled or failed releases nothing.
    let holding (g: SemaphoreSlim) (ct: CancellationToken) (work: unit -> Task<unit>) =
        task {
            let taken = ref false

            try
                do! g.WaitAsync ct
                taken.Value <- true
                do! work ()
            finally
                if taken.Value then
                    taken.Value <- false
                    g.Release() |> ignore
        }

    let gloasAt (epoch: Epoch) = spec.IsGloasAt epoch

    /// GLOAS_FORK_EPOCH.
    let forkEpoch =
        match spec.Forks |> Array.tryFind (fun f -> f.Name = Gloas) with
        | Some f -> ValueSome f.Epoch
        | None -> ValueNone

    let isForkEpoch (epoch: Epoch) = forkEpoch = ValueSome epoch

    /// Whether a node serves the PTC duties of `epoch` now. The PTC of the fork epoch is computed
    /// at the fork, so its duties do not exist before the fork epoch starts (beacon-APIs
    /// duties/ptc.yaml); every later epoch's are served an epoch ahead.
    let ptcServed (epoch: Epoch) =
        gloasAt epoch
        && (not (isForkEpoch epoch)
            || match clock.CurrentSlot with
               | ValueSome s -> spec.EpochOf s >= epoch
               | ValueNone -> false)

    let activeKey (key: PubKey) =
        match registry.TryGet key with
        | ValueSome k -> k.State = KeyState.Active
        | ValueNone -> false

    let availableSignal (slot: Slot) =
        lock gate (fun () ->
            match available.TryGetValue slot with
            | true, t -> t
            | _ ->
                let t = TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
                available[slot] <- t
                t)

    let request key priority deadline duty = Duty.request spec gvr key priority deadline duty

    let feeRecipientOf (key: PubKey) =
        match registry.SettingsOf(key).FeeRecipient with
        | ValueSome f -> ValueSome f
        | ValueNone -> core.Defaults.FeeRecipient

    /// The key's own gas limit, else the default of the proposal slot's epoch: the chain's
    /// GAS_LIMIT_SCHEDULE counts by the duty's epoch, not by the clock.
    let gasLimitOf (key: PubKey) (slot: Slot) =
        core.Defaults.GasLimitFor(registry.SettingsOf(key).GasLimit, spec.EpochOf slot)

    let addressBytes (hex: string) = Hex.tryDecodeFixed 20 hex

    // ---- PTC ----

    let fetchPtc (epoch: Epoch) (ct: CancellationToken) =
        task {
            let version = registry.Version

            let indices =
                registry.Active
                |> List.choose (fun k ->
                    match k.Index with
                    | ValueSome i -> Some i
                    | ValueNone -> None)

            if indices.IsEmpty then
                lock gate (fun () ->
                    ptcDuties[epoch] <-
                        {
                            DependentRoot = Root.Zero
                            ExecutionOptimistic = false
                            Data = [||]
                        }

                    ptcVersion[epoch] <- version)
            else
                // As the scheduler's duties: a verified answer is preferred, an optimistic one is
                // used with a warning when no node gives a verified answer in time.
                match!
                    nodes.CallPreferring(
                        (fun b -> b.PtcDuties(epoch, indices, ct)),
                        (fun d -> not d.ExecutionOptimistic),
                        NodeRole.Duties
                    )
                with
                | Ok d ->
                    if d.ExecutionOptimistic then
                        log.Warn
                            $"epoch {epoch}: PTC duties come from an optimistic beacon node (no node answered with a verified head); used anyway"

                    lock gate (fun () ->
                        ptcDuties[epoch] <- d
                        ptcVersion[epoch] <- version
                        staleEpochs.Remove epoch |> ignore
                        ptcFailedAt.Remove epoch |> ignore)

                    if d.Data.Length > 0 then
                        log.Debug $"epoch {epoch}: {d.Data.Length} PTC duties"
                | Error e ->
                    lock gate (fun () -> ptcFailedAt[epoch] <- defaultValueArg clock.CurrentSlot 0UL)
                    log.Warn $"epoch {epoch}: PTC duties failed: {e.Describe}"
        }

    /// Fetches the PTC duties of `epoch` when a node serves them and they are missing, stale
    /// (a new dependent root) or from before a key change. After a failed fetch the next try is
    /// in the next slot, unless `again`.
    let ensurePtc (epoch: Epoch) (again: bool) (ct: CancellationToken) =
        task {
            if ptcServed epoch then
                do!
                    holding ptcGate ct (fun () ->
                        task {
                            let version = registry.Version
                            let now = defaultValueArg clock.CurrentSlot 0UL

                            let need =
                                lock gate (fun () ->
                                    let failedNow =
                                        match ptcFailedAt.TryGetValue epoch with
                                        | true, s -> s = now
                                        | _ -> false

                                    (again || not failedNow)
                                    && (not (ptcDuties.ContainsKey epoch)
                                        || staleEpochs.Contains epoch
                                        || (match ptcVersion.TryGetValue epoch with
                                            | true, v -> v <> version
                                            | _ -> true)))

                            if need then
                                do! fetchPtc epoch ct
                        })
        }

    /// The latest time the PTC vote of a slot starts: 5% of the slot before
    /// PAYLOAD_ATTESTATION_DUE_BPS, so the vote is out by the due time.
    let voteLatest (slot: Slot) =
        clock.SlotStart slot
        + spec.Bps(if spec.PayloadAttestationDueBps > 500UL then spec.PayloadAttestationDueBps - 500UL else 0UL)

    /// The fetch a slot start makes when the duties of the slot's epoch are missing. The fork
    /// epoch's duties exist only from the fork on, so a node whose clock is a little behind the
    /// VC's still answers 400 at the start of the fork slot. One try per slot would lose the
    /// seats of that slot: the fork epoch gets up to forkPtcTries, the last before `voteLatest`.
    /// Every other epoch's duties were asked for an epoch ahead and get one try.
    let ensurePtcAtSlot (slot: Slot) (ct: CancellationToken) =
        task {
            let epoch = spec.EpochOf slot
            do! ensurePtc epoch false ct

            if isForkEpoch epoch then
                let missing () = lock gate (fun () -> not (ptcDuties.ContainsKey epoch))
                let latest = voteLatest slot
                let mutable pause = forkPtcPause
                let mutable tries = 1

                while missing () && tries < forkPtcTries && clock.Now + pause < latest do
                    do! clock.WaitUntil(clock.Now + pause, ct)
                    pause <- pause + pause
                    tries <- tries + 1
                    do! ensurePtc epoch true ct
        }

    /// The PTC seats of this VC's active keys at a slot.
    let ptcAt (slot: Slot) =
        lock gate (fun () ->
            match ptcDuties.TryGetValue(spec.EpochOf slot) with
            | true, d -> d.Data |> Array.filter (fun x -> x.Slot = slot)
            | _ -> [||])
        |> Array.filter (fun d -> activeKey d.PubKey)

    /// `duties`: a fetch of the slot's PTC duties still running, or a completed task.
    let payloadAttest (slot: Slot) (duties: Task) (ct: CancellationToken) =
        task {
            // Vote once the node has the envelope and blobs (execution_payload_available), and no
            // later than 5% of the slot before PAYLOAD_ATTESTATION_DUE_BPS, so the vote is out by
            // then. The duties are read after the wait: those of an epoch's first slot may still be
            // in flight at the slot start.
            let latest = voteLatest slot

            use cts = CancellationTokenSource.CreateLinkedTokenSource ct
            let! _ = Task.WhenAny((availableSignal slot).Task, clock.WaitUntil(latest, cts.Token))
            cts.Cancel()
            ct.ThrowIfCancellationRequested()
            // The fork epoch's duties are fetched from the slot start on. A payload that is
            // there before they are must not cost the vote: wait for them, to `latest` at most.
            if not duties.IsCompleted then
                use fetchCts = CancellationTokenSource.CreateLinkedTokenSource ct
                let! _ = Task.WhenAny(duties, clock.WaitUntil(latest, fetchCts.Token))
                fetchCts.Cancel()
                ct.ThrowIfCancellationRequested()

            let mine = ptcAt slot

            if mine.Length > 0 then
                // With ptc_consensus_threshold above 1 the nodes are polled for agreement until 2.5%
                // of the slot before the due time (300 ms at 12 s), so signing and submission fit.
                let pollUntil =
                    clock.SlotStart slot
                    + spec.Bps(
                        if spec.PayloadAttestationDueBps > 250UL then spec.PayloadAttestationDueBps - 250UL else 0UL
                    )

                match! nodes.PayloadAttestationData(slot, pollUntil, ct) with
                | Error e ->
                    // Counted, so EplixDutiesMissed shows PTC votes lost below ptc_consensus_threshold.
                    Metrics.missed "payload_attestation" Metrics.Reason.BeaconNode mine.Length
                    log.Warn $"slot {slot}: payload attestation data: {e}"
                | Ok ValueNone -> log.Info $"slot {slot}: the node saw no block; no PTC vote (validator.md)"
                | Ok(ValueSome data) when data.Slot <> slot ->
                    Metrics.missed "payload_attestation" Metrics.Reason.BeaconNode mine.Length
                    log.Warn $"slot {slot}: payload attestation data for slot {data.Slot}"
                | Ok(ValueSome data) ->
                    let deadline = clock.SlotStart(slot + 1UL)

                    let reqs =
                        Duty.requests
                            spec
                            gvr
                            (mine |> Array.map (fun d -> d.PubKey))
                            Priority.High
                            deadline
                            (Duty.PayloadAttestation data)

                    let! outcomes = pipeline.SignBurst(reqs, ct)
                    Metrics.missedOutcomes "payload_attestation" outcomes

                    let msgs =
                        Array.zip mine outcomes
                        |> Array.choose (fun (d, o) ->
                            match o with
                            | Signed s ->
                                Some
                                    {
                                        ValidatorIndex = d.ValidatorIndex
                                        Data = data
                                        Signature = s
                                    }
                            | Refused(Paused _) -> None // an emergency switch, logged once when it changed
                            | Refused(LostToPeer _) -> None // normal for an HA pair, the pipeline logs it at Info
                            | o ->
                                log.Warn $"slot {slot}: PTC vote of {d.PubKey.Short} not signed: {o.Describe}"
                                None)

                    if msgs.Length > 0 then
                        match!
                            nodes.Broadcast(
                                (fun b -> b.SubmitPayloadAttestations(msgs, ct)),
                                NodeRole.AttestationPublish,
                                BroadcastTopic.Attestations
                            )
                        with
                        | Ok() ->
                            Metrics.completed "payload_attestation" msgs.Length
                            note (PayloadAttested(slot, msgs.Length))

                            log.Info
                                $"slot {slot}: {msgs.Length} PTC votes, payload present {data.PayloadPresent}, blobs {data.BlobDataAvailable}"
                        | Error e ->
                            Metrics.missed "payload_attestation" Metrics.Reason.Submit msgs.Length
                            log.Warn $"slot {slot}: submitting PTC votes: {e.Describe}"
        }

    // ---- Proposer preferences ----

    /// The v2 proposer duties of `epoch` for the scheduler's `duties`, asked once per answer of
    /// the scheduler's. ValueNone while there is none: every node asked answered 404 or 405 (no
    /// v2 endpoint; warned once, asked again when the clock's epoch changes), or the call failed
    /// (one warning per clock epoch; asked again after 1, 2 and 4 slots, then every 8).
    let v2Duties (epoch: Epoch) (duties: Duties<ProposerDuty>) (now: Slot) (ct: CancellationToken) =
        task {
            let clockEpoch = spec.EpochOf now

            let state =
                lock gate (fun () ->
                    match preferenceDuties.TryGetValue epoch with
                    | true, s when obj.ReferenceEquals(s.For, duties) && (s.Answer.IsSome || s.AskedIn = clockEpoch) ->
                        ValueSome s
                    | _ -> ValueNone)

            match state with
            | ValueSome s when s.Answer.IsSome || s.Missing || now < s.NextTry -> return s.Answer
            | _ ->
                let fails =
                    match state with
                    | ValueSome s -> s.Fails
                    | ValueNone -> 0
                // Each node's answer: the call itself returns one node's error only.
                let answers = ConcurrentQueue<Result<Duties<ProposerDuty>, ApiError>>()

                let ask (b: BeaconClient) =
                    task {
                        let! r = b.ProposerDutiesV2(epoch, ct)
                        answers.Enqueue r
                        return r
                    }

                let keep (s: V2Duties) = lock gate (fun () -> preferenceDuties[epoch] <- s)

                let fresh =
                    {
                        For = duties
                        AskedIn = clockEpoch
                        Answer = ValueNone
                        Missing = false
                        Fails = 0
                        NextTry = 0UL
                    }

                match! nodes.CallPreferring(ask, (fun d -> not d.ExecutionOptimistic), NodeRole.Duties) with
                | Ok v2 ->
                    keep { fresh with Answer = ValueSome v2 }
                    return ValueSome v2
                | Error last ->
                    let failures =
                        answers
                        |> Seq.choose (fun r ->
                            match r with
                            | Error(ApiError.Http((404 | 405), _)) -> None
                            | Error e -> Some e
                            | Ok _ -> None)
                        |> List.ofSeq

                    if failures.IsEmpty && not answers.IsEmpty then
                        keep { fresh with Missing = true }

                        if not v2Warned then
                            v2Warned <- true

                            log.Warn
                                $"epoch {epoch}: no beacon node serves the v2 proposer duties (GET /eth/v2/validator/duties/proposer), which name the dependent root of proposer preferences; none are sent, and builders' bids for this VC's slots are ignored. Asked again each epoch"
                    else
                        let e = if failures.IsEmpty then last else failures.Head
                        let pause = 1UL <<< min fails 3

                        keep
                            { fresh with
                                Fails = fails + 1
                                NextTry = now + pause
                            }

                        if fails = 0 then
                            log.Warn
                                $"epoch {epoch}: v2 proposer duties: {e.Describe}; no proposer preferences for the epoch until a node answers"
                        else
                            log.Debug $"epoch {epoch}: v2 proposer duties, try {fails + 1}: {e.Describe}"

                    return ValueNone
        }

    /// ProposerPreferences for the future proposal slots of `epoch` (validator.md, "Broadcasting
    /// SignedProposerPreferences"): once per slot and dependent root. The root is the one of the
    /// v2 proposer duties (get_shuffling_dependent_root): nodes reject a later block, such as the
    /// v1 root (p2p-interface.md, validate_proposer_preferences_gossip). The slots and keys
    /// are the scheduler's, from v1, and v2 is asked only while a proposal is ahead.
    let sendPreferences (view: SchedulerView) (epoch: Epoch) (ct: CancellationToken) =
        task {
            let now = defaultValueArg clock.CurrentSlot 0UL

            let ahead =
                match view.ProposerDuties epoch with
                | ValueSome duties when duties.Data |> Array.exists (fun d -> d.Slot > now && activeKey d.PubKey) ->
                    ValueSome duties
                | _ -> ValueNone

            let! v2 =
                match ahead with
                | ValueSome duties -> v2Duties epoch duties now ct
                | ValueNone -> Task.FromResult ValueNone

            match ahead, v2 with
            | ValueNone, _
            | _, ValueNone -> ()
            | ValueSome v1, ValueSome duties ->
                let todo =
                    v1.Data
                    |> Array.filter (fun d ->
                        d.Slot > now
                        && activeKey d.PubKey
                        // A slot the two answers give to different validators (a reorg between
                        // them) waits for the scheduler's next fetch.
                        && duties.Data
                           |> Array.exists (fun x -> x.Slot = d.Slot && x.ValidatorIndex = d.ValidatorIndex)
                        && lock gate (fun () ->
                            let key = struct (d.Slot, duties.DependentRoot)

                            not (preferencesSent.Contains key)
                            && match preferencesRefused.TryGetValue key with
                               | true, struct (tries, next) -> tries < preferenceTries && now >= next
                               | _ -> true))

                let prefs =
                    todo
                    |> Array.choose (fun d ->
                        match feeRecipientOf d.PubKey |> ValueOption.bind addressBytes with
                        | ValueSome fee ->
                            Some(
                                d,
                                {
                                    DependentRoot = duties.DependentRoot
                                    ProposalSlot = d.Slot
                                    ValidatorIndex = d.ValidatorIndex
                                    FeeRecipient = fee
                                    TargetGasLimit = gasLimitOf d.PubKey d.Slot
                                }
                            )
                        | ValueNone ->
                            if lock gate (fun () -> missingFeeRecipient.Add d.PubKey) then
                                log.Warn
                                    $"key {d.PubKey.Short}: no fee recipient, so no proposer preferences; builders' bids for its slots are ignored"

                            None)

                if prefs.Length > 0 then
                    let reqs =
                        prefs
                        |> Array.map (fun (d, p) ->
                            request d.PubKey Priority.Low (clock.SlotStart d.Slot) (Duty.ProposerPreferences p))

                    let! outcomes = pipeline.SignBurst(reqs, ct)

                    let signed =
                        Array.zip prefs outcomes
                        |> Array.choose (fun ((d, p), o) ->
                            match o with
                            | Signed s -> Some { Message = p; Signature = s }
                            | Refused(Paused _) -> None // an emergency switch, logged once when it changed
                            | o ->
                                log.Warn
                                    $"slot {d.Slot}: proposer preferences of {d.PubKey.Short} not signed: {o.Describe}"

                                None)

                    if signed.Length > 0 then
                        // Each node's answer: a failed broadcast returns one node's error only.
                        let answers = ConcurrentQueue<Result<unit, ApiError>>()

                        let submit (b: BeaconClient) =
                            task {
                                let! r = b.SubmitProposerPreferences(signed, ct)
                                answers.Enqueue r
                                return r
                            }

                        let refusal (r: Result<unit, ApiError>) =
                            match r with
                            | Error(ApiError.Http(400, _))
                            | Error(ApiError.Rejected _) -> true
                            | _ -> false

                        match! nodes.Broadcast(submit, NodeRole.BlockPublish, BroadcastTopic.Preparations) with
                        | Ok() ->
                            lock gate (fun () ->
                                for s in signed do
                                    preferencesSent.Add(struct (s.Message.ProposalSlot, s.Message.DependentRoot))
                                    |> ignore)

                            let slots = signed |> Array.map (fun s -> s.Message.ProposalSlot) |> List.ofArray
                            note (PreferencesSent slots)
                            log.Info $"""proposer preferences for slots {String.Join(", ", slots)}"""
                        | Error e when not answers.IsEmpty && answers |> Seq.forall refusal ->
                            // Every node's check failed. A node that timed out or failed in
                            // another way may still take the message, so that is no refusal
                            // and the next slot sends again. With failures per item, a node
                            // accepted the other items.
                            let refusedAt (i: int) =
                                answers
                                |> Seq.forall (fun r ->
                                    match r with
                                    | Error(ApiError.Rejected failures) ->
                                        failures |> List.exists (fun f -> f.Index = i)
                                    | _ -> true)

                            let refused, accepted =
                                signed |> Array.indexed |> Array.partition (fun (i, _) -> refusedAt i)

                            let key (s: SignedProposerPreferences) =
                                struct (s.Message.ProposalSlot, s.Message.DependentRoot)
                            // The tries are spread over the slots left: a quarter of an epoch
                            // apart, or a third of the slots to the proposal when that is less.
                            let pause (s: SignedProposerPreferences) =
                                min
                                    (max 1UL (spec.SlotsPerEpoch / 4UL))
                                    (max 1UL ((s.Message.ProposalSlot - now) / 3UL))

                            let tries =
                                lock gate (fun () ->
                                    for _, s in accepted do
                                        preferencesSent.Add(key s) |> ignore

                                    [
                                        for _, s in refused do
                                            let n =
                                                match preferencesRefused.TryGetValue(key s) with
                                                | true, struct (n, _) -> n + 1
                                                | _ -> 1

                                            preferencesRefused[key s] <- struct (n, now + pause s)
                                            n
                                    ])

                            if accepted.Length > 0 then
                                note (PreferencesSent [ for _, s in accepted -> s.Message.ProposalSlot ])

                            let slots = refused |> Array.map (fun (_, s) -> string s.Message.ProposalSlot)

                            let next =
                                if tries |> List.forall (fun n -> n >= preferenceTries) then
                                    "not sent again unless the dependent root changes"
                                else
                                    $"sent at most {preferenceTries} times per slot and dependent root"

                            log.Warn
                                $"""proposer preferences for slots {String.Join(", ", slots)} refused: {e.Describe}; {next}"""
                        | Error e -> log.Warn $"submitting proposer preferences: {e.Describe}"
        }

    // ---- Proposals ----

    /// How long before the slot ends an envelope publish stops waiting for the node's answer,
    /// so the node can still be asked whether it holds the envelope: a sixth of the slot.
    let envelopeCheckWindow = TimeSpan.FromTicks(clock.SlotDuration.Ticks / 6L)

    /// Whether one of `sentTo` holds the envelope of block `root`, asked at once: true with the
    /// first node that says so, without a wait for the others. The asks end with the slot, and
    /// no earlier than `least` from now. A node that fails to answer counts as not holding it.
    let anyHolds
        (sentTo: BeaconClient list)
        (root: Root)
        (slotEnd: DateTimeOffset)
        (least: TimeSpan)
        (ct: CancellationToken)
        =
        task {
            use timer = new CancellationTokenSource(max least (slotEnd - clock.Now), clock.Time)
            use cts = CancellationTokenSource.CreateLinkedTokenSource(ct, timer.Token)

            let ask (b: BeaconClient) : Task<bool> =
                task {
                    try
                        match! b.HasExecutionPayloadEnvelope(root, cts.Token) with
                        | Ok held -> return held
                        | Error e ->
                            log.Debug $"envelope of block {root.Hex}: {e.Describe}"
                            return false
                    with :? OperationCanceledException ->
                        return false
                }

            let pending = List<Task<bool>>(sentTo |> List.map ask)
            let mutable held = false

            while not held && pending.Count > 0 do
                let! answered = Task.WhenAny pending
                pending.Remove answered |> ignore
                held <- answered.Result

            // The asks still open have nothing left to tell.
            cts.Cancel()
            return held
        }

    /// Whether a node holds an envelope whose publish timed out. The nodes it went to are asked
    /// at once and then again each quarter of the check window while the slot lasts.
    let envelopeHeld (sentTo: BeaconClient list) (root: Root) (slotEnd: DateTimeOffset) (ct: CancellationToken) =
        task {
            let pause = TimeSpan.FromTicks(envelopeCheckWindow.Ticks / 4L)
            let mutable held = false
            let mutable asking = true

            while asking do
                let! answer = anyHolds sentTo root slotEnd pause ct
                held <- answer
                ct.ThrowIfCancellationRequested()
                let next = clock.Now + pause

                if held || next >= slotEnd then asking <- false else do! clock.WaitUntil(next, ct)

            return held
        }

    let header (block: Ssz.SszValue) : BeaconBlockHeader =
        let b = Gloas.f block

        {
            Slot = Codec.asU b[0]
            ProposerIndex = Codec.asU b[1]
            ParentRoot = Root.Of(Codec.asBytes b[2])
            StateRoot = Root.Of(Codec.asBytes b[3])
            BodyRoot = Root.Of(Ssz.hashTreeRoot (Schemas.Gloas.beaconBlockBody preset) b[4])
        }

    /// Checks a self-build's payload against its bid and the key. ValueSome: the reason to refuse.
    /// The payload must pay the key's fee recipient (when the key has one) and be the payload the
    /// bid commits to. It hashes nothing, so `check` can run it on every node's answer.
    let payloadProblem (d: ProposerDuty) (bid: Gloas.Bid) (env: Ssz.SszValue) : string voption =
        let e = Gloas.f env
        let payload = Gloas.f e[0]
        let fee = feeRecipientOf d.PubKey |> ValueOption.bind addressBytes

        if fee.IsSome && not (Gloas.same (Codec.asBytes payload[1]) fee.Value) then
            ValueSome $"the payload pays {Hex.encodeArray (Codec.asBytes payload[1])}, not the key's fee recipient"
        elif not (Gloas.same (Codec.asBytes payload[12]) bid.BlockHash) then
            ValueSome $"the envelope's block hash {Hex.encodeArray (Codec.asBytes payload[12])} is not the bid's"
        elif
            Codec.asU payload[7] <> bid.GasLimit
            || not (Gloas.same (Codec.asBytes payload[0]) bid.ParentBlockHash)
            || not (Gloas.same (Codec.asBytes payload[5]) bid.PrevRandao)
        then
            ValueSome "the envelope's gas limit, parent hash or prev_randao is not the bid's"
        else
            ValueNone

    /// Checks a produced block before the VC signs it. Error: the reason. It runs on
    /// every node's answer before the choice, so it hashes nothing: slot, proposer and parent are
    /// read from the block, and the body root is computed once, for the chosen block.
    /// An external builder's bid must pay the key's fee recipient: a node that missed
    /// prepare_beacon_proposer, or lies, takes bids for another one. A self-build bid's
    /// fee_recipient is not checked: it is where a builder payment goes, and a self-build bid pays
    /// none (value 0; Lighthouse sets it to zero). A self-build pays the execution fees through
    /// its payload: a payload that came with the block is checked here, so a node with a bad one
    /// loses to another node's good block, and envelopeProblem checks every payload before the
    /// block is signed. A key with no fee recipient (not even the default) has nothing to compare
    /// against; a key whose fee recipient does not decode as an address gets no block signed. The
    /// bid's gas_limit is not checked against the key's target: the EL moves the limit toward the target by at most 1/1024 of
    /// the parent's limit per block, and the VC does not have the parent's limit.
    let check (d: ProposerDuty) (config: BuilderConfig) (p: ProducedBlockV4) : Result<Gloas.Bid, string> =
        let b = Gloas.f p.Block
        let blockSlot, proposer = Codec.asU b[0], Codec.asU b[1]
        let parent = Root.Of(Codec.asBytes b[2])
        let bid = Gloas.bid (Gloas.bidOf p.Block)
        let configured = feeRecipientOf d.PubKey
        let fee = configured |> ValueOption.bind addressBytes

        if configured.IsSome && fee.IsNone then
            // A fee recipient that does not decode must not turn the bid check off.
            Error $"the key's fee recipient '{configured.Value}' is not a 20-byte address"
        elif p.Version <> "gloas" then
            Error $"block version {p.Version}"
        elif blockSlot <> d.Slot || proposer <> d.ValidatorIndex then
            Error $"the block is for slot {blockSlot}, proposer {proposer}"
        elif bid.Slot <> d.Slot then
            Error $"the bid is for slot {bid.Slot}"
        elif bid.ParentBlockRoot <> parent then
            Error $"the bid builds on block {bid.ParentBlockRoot.Hex}, the block's parent is {parent.Hex}"
        elif bid.BuilderIndex = Gloas.selfBuild then
            if bid.Value <> 0UL then
                Error "a self-build bid with a value"
            else
                match p.Included with
                | ValueSome(struct (env, _, _)) ->
                    match payloadProblem d bid env with
                    | ValueSome why -> Error why
                    | ValueNone -> Ok bid
                | ValueNone -> Ok bid
        elif fee.IsSome && not (Gloas.same fee.Value bid.FeeRecipient) then
            Error $"the bid pays {Hex.encodeArray bid.FeeRecipient}, not the key's fee recipient"
        else
            match p.BuilderUrl, core.Builder() with
            | ValueSome url, ValueSome hooks ->
                match hooks.CheckBid d url (Gloas.signedBidOf p.Block) with
                | Ok() -> Ok bid
                | Error e -> Error e
            | ValueSome url, ValueNone -> Error $"a builder API bid from {url}, and this build has no builder module"
            | ValueNone, _ ->
                // A p2p bid: its value alone against the p2p floor. The execution payment is a
                // promise outside the protocol that nothing enforces; a builder API bid counts it
                // only up to the builder's max_execution_payment, and p2p bids have no such cap.
                if bid.Value < config.P2pMinBid then
                    Error
                        $"a p2p bid of {bid.Value} Gwei (execution payment {bid.ExecutionPayment} not counted), below the minimum {config.P2pMinBid}"
                else
                    Ok bid

    /// Checks a self-built envelope against its block, its bid and the key, before the block is
    /// signed. ValueSome: the reason to refuse. The envelope must belong to the block, and its
    /// payload must pass payloadProblem.
    let envelopeProblem
        (d: ProposerDuty)
        (bid: Gloas.Bid)
        (h: BeaconBlockHeader)
        (blockRoot: Root)
        (env: Ssz.SszValue)
        : string voption =
        let e = Gloas.f env
        let payload = Gloas.f e[0]

        if
            Codec.asU e[2] <> Gloas.selfBuild
            || Root.Of(Codec.asBytes e[3]) <> blockRoot
            || Root.Of(Codec.asBytes e[4]) <> h.ParentRoot
            || Codec.asU payload[18] <> h.Slot
        then
            ValueSome "the envelope does not belong to the block"
        else
            payloadProblem d bid env

    let propose (d: ProposerDuty) (ct: CancellationToken) : Task<bool> =
        task {
            let slot = d.Slot
            let epoch = spec.EpochOf slot

            let fail (reason: string) (why: string) =
                Metrics.missed "block" reason 1
                note (ProposalFailed(slot, why))
                log.Error $"slot {slot}: proposal by {d.PubKey.Short} failed: {why}"
                false

            let deadline = clock.SlotStart(slot + 1UL)

            match! pipeline.Sign(request d.PubKey Priority.High deadline (Duty.RandaoReveal epoch), ct) with
            | Signed reveal ->
                // Per node: each node gets its own client codes after the text.
                let graffiti (b: BeaconClient) = core.Graffiti.For(d, epoch, b)

                let! builders =
                    task {
                        match core.Builder() with
                        | ValueSome hooks ->
                            try
                                return! hooks.EntriesFor d ct
                            with e ->
                                log.Warn $"slot {slot}: builder entries: {e.Message}; p2p bids and self-build only"
                                return []
                        | ValueNone -> return []
                    }

                let config =
                    {
                        P2pMinBid = settings.P2pMinBid
                        P2pBuilderBoostFactor = settings.P2pBuilderBoostFactor
                        Builders = builders
                    }

                let soft = clock.SlotStart slot + TimeSpan.FromTicks((spec.AttestationDue slot).Ticks / 2L)
                // Every node's answer is checked before the highest value is taken, so a claimed
                // value counts only for a block the VC would sign (`only` adds a rule to the check).
                let produce (c: BuilderConfig) (only: ProducedBlockV4 -> string voption) =
                    nodes.HighestValue(
                        (fun b -> b.ProduceBlockV4(slot, reveal, graffiti b, settings.IncludePayload, c, preset, ct)),
                        (fun (p: ProducedBlockV4) -> p.ConsensusBlockValue + p.ExecutionPayloadValue),
                        soft,
                        ct,
                        NodeRole.BlockData,
                        fun p ->
                            match check d c p with
                            | Error why -> ValueSome why
                            | Ok _ -> only p
                    )

                let! first = produce config (fun _ -> ValueNone)

                let! chosen =
                    task {
                        match first with
                        | Ok(p, node) ->
                            match check d config p with
                            | Ok bid -> return Ok(p, node, bid)
                            | Error why -> return Error why
                        | Error(ApiError.Invalid why) ->
                            // No answer passed the check: a bad bid is not signed; ask again for a
                            // local block.
                            log.Warn $"slot {slot}: {why}; asking for a self-built block"

                            let local =
                                {
                                    P2pMinBid = 0UL
                                    P2pBuilderBoostFactor = 0UL
                                    Builders = []
                                }

                            let selfBuilt (p: ProducedBlockV4) =
                                if (Gloas.bid (Gloas.bidOf p.Block)).BuilderIndex = Gloas.selfBuild then
                                    ValueNone
                                else
                                    ValueSome "the node returned a builder's bid when asked for a local block"

                            match! produce local selfBuilt with
                            | Error e -> return Error $"produce block (self-build): {e.Describe}"
                            | Ok(p2, node2) ->
                                match check d local p2 with
                                | Ok bid -> return Ok(p2, node2, bid)
                                | Error why2 -> return Error why2
                        | Error e -> return Error $"produce block: {e.Describe}"
                    }

                match chosen with
                | Error why -> return fail Metrics.Reason.BeaconNode why
                | Ok(p, node, bid) ->
                    let h = header p.Block
                    let selfBuilt = bid.BuilderIndex = Gloas.selfBuild
                    // A self-build pays the execution fees through the payload, not the bid, so
                    // its envelope is checked before the block is signed: the block commits to the
                    // payload through the bid's block hash, and a payload that pays someone else
                    // gets no signature at all. Without include_payload the envelope comes from
                    // the node that built it, before the block is signed.
                    let! selfEnvelope =
                        task {
                            if not selfBuilt then
                                return Ok ValueNone
                            else
                                let blockRoot = Codec.hashBeaconBlockHeader h

                                let! got =
                                    task {
                                        match p.Included with
                                        | ValueSome(struct (env, _, _)) -> return Ok env
                                        | ValueNone ->
                                            match! node.ExecutionPayloadEnvelope(slot, blockRoot, preset, ct) with
                                            | Ok env -> return Ok env
                                            | Error e -> return Error $"envelope: {e.Describe}"
                                    }

                                match got with
                                | Error why -> return Error why
                                | Ok env ->
                                    match envelopeProblem d bid h blockRoot env with
                                    | ValueSome why -> return Error why
                                    | ValueNone -> return Ok(ValueSome env)
                        }

                    match selfEnvelope with
                    | Error why -> return fail Metrics.Reason.BeaconNode why
                    | Ok selfEnv ->
                        // The block is small and encodes here. On the thread pool while it is signed:
                        // for an envelope that came with the block, its root and its encoding with the
                        // blobs (2 MB), which the envelope needs once the block is out.
                        let unsignedBlock =
                            UnsignedPublication(
                                Schemas.Gloas.signedBeaconBlock preset,
                                (fun sg -> Ssz.Fields [| p.Block; sg |]),
                                [ 1 ]
                            )

                        let early =
                            match p.Included with
                            | ValueSome(struct (env, proofs, blobs)) when selfBuilt ->
                                let root =
                                    Task.Run(fun () ->
                                        Root.Of(Ssz.hashTreeRoot (Schemas.Gloas.executionPayloadEnvelope preset) env))

                                let encoding =
                                    Task.Run(fun () ->
                                        UnsignedPublication(
                                            Schemas.Gloas.signedExecutionPayloadEnvelopeContents preset,
                                            (fun sg -> Ssz.Fields [| Ssz.Fields [| env; sg |]; proofs; blobs |]),
                                            [ 0; 1 ]
                                        ))

                                ValueSome(struct (env, root, encoding))
                            | _ -> ValueNone

                        match! pipeline.Sign(request d.PubKey Priority.High deadline (Duty.Block h), ct) with
                        | Signed s ->
                            let signedBlock = unsignedBlock.WithSignature s.Bytes

                            let publish (b: BeaconClient) =
                                match p.BuilderUrl with
                                | ValueSome url -> b.PublishBlock("gloas", signedBlock, ct, url)
                                | ValueNone -> b.PublishBlock("gloas", signedBlock, ct)

                            match! nodes.Broadcast(publish, NodeRole.BlockPublish, BroadcastTopic.Blocks) with
                            | Error e -> return fail Metrics.Reason.Submit $"publish: {e.Describe}"
                            | Ok() ->
                                let root = Codec.hashBeaconBlockHeader h
                                note (BlockProposed(slot, root, selfBuilt))

                                log.Info
                                    $"""slot {slot}: block {root.Hex} proposed by {d.PubKey.Short}, {(if selfBuilt then "self-built" else $"bid of builder {bid.BuilderIndex}")}"""

                                if not selfBuilt then
                                    // The winning builder releases the envelope.
                                    return true
                                else
                                    let env = selfEnv.Value

                                    let msg =
                                        {
                                            Schema = Schemas.Gloas.executionPayloadEnvelope preset
                                            Value = env
                                        }

                                    let duty = Duty.PayloadEnvelope(slot, msg)

                                    let! req =
                                        task {
                                            match early with
                                            // The root of this same envelope value, hashed ahead.
                                            | ValueSome(struct (e, root, _)) when obj.ReferenceEquals(e, env) ->
                                                let! r = root

                                                return
                                                    Duty.requestWithRoot spec gvr d.PubKey Priority.High deadline duty r
                                            | _ -> return request d.PubKey Priority.High deadline duty
                                        }

                                    match! pipeline.Sign(req, ct) with
                                    | Signed es ->
                                        let signedEnv = Ssz.Fields [| env; Ssz.Bytes es.Bytes |]

                                        // A node answers once it has broadcast and imported
                                        // the envelope, so the wait runs until shortly
                                        // before the slot ends, and a send that got no
                                        // answer is not a failure yet.
                                        let until = deadline - envelopeCheckWindow
                                        let timedOut = ref false

                                        let send (b: BeaconClient) (envelope: Publication) (blobs: bool) =
                                            task {
                                                let! r =
                                                    b.PublishExecutionPayloadEnvelope(
                                                        envelope,
                                                        blobs,
                                                        ct,
                                                        until,
                                                        clock.Time
                                                    )

                                                if r = Error ApiError.Timeout then
                                                    timedOut.Value <- true

                                                return r
                                            }

                                        let! published =
                                            match early with
                                            | ValueSome(struct (_, _, encoding)) ->
                                                // Stateless: the blobs go with it, so every node can take it.
                                                task {
                                                    let! unsigned = encoding
                                                    let contents = unsigned.WithSignature es.Bytes

                                                    return!
                                                        nodes.Broadcast(
                                                            (fun b -> send b contents true),
                                                            NodeRole.BlockPublish,
                                                            BroadcastTopic.Blocks
                                                        )
                                                }
                                            | ValueNone ->
                                                // Stateful: only the node that built it holds the blobs.
                                                send
                                                    node
                                                    (Publication.Of(
                                                        Schemas.Gloas.signedExecutionPayloadEnvelope preset,
                                                        signedEnv
                                                    ))
                                                    false

                                        match published with
                                        | Ok() ->
                                            note (EnvelopePublished(slot, root))
                                            log.Info $"slot {slot}: payload envelope published"
                                            return true
                                        | Error err when timedOut.Value ->
                                            let sentTo =
                                                match early with
                                                | ValueSome _ ->
                                                    nodes.NodesWith NodeRole.BlockPublish
                                                    |> List.filter (fun b -> nodes.InUse b)
                                                | ValueNone -> [ node ]

                                            match! envelopeHeld sentTo root deadline ct with
                                            | true ->
                                                note (EnvelopePublished(slot, root))

                                                log.Warn
                                                    $"slot {slot}: publish envelope: {err.Describe}, but the node holds the envelope; it counts as published"

                                                return true
                                            | false ->
                                                return
                                                    fail
                                                        Metrics.Reason.Submit
                                                        $"publish envelope: {err.Describe}; a send timed out, and no node holds the envelope"
                                        | Error err ->
                                            return fail Metrics.Reason.Submit $"publish envelope: {err.Describe}"
                                    | other ->
                                        return fail (Metrics.missReason other) $"envelope signature: {other.Describe}"
                        // Normal for an HA pair: the pipeline logs the loss at Info.
                        | Refused(LostToPeer _ as r) ->
                            Metrics.missed "block" Metrics.Reason.LostToPeer 1
                            note (ProposalFailed(slot, $"block signature: {r.Describe}"))
                            log.Debug $"slot {slot}: proposal by {d.PubKey.Short} skipped: {r.Describe}"
                            return false
                        | other -> return fail (Metrics.missReason other) $"block signature: {other.Describe}"
            | other -> return fail (Metrics.missReason other) $"RANDAO reveal: {other.Describe}"
        }

    /// Marks PTC duties stale when `root`, the dependent root of the attester duties of `epoch`, is
    /// not the one they were fetched under (beacon-APIs duties/ptc.yaml). `now` is the epoch of
    /// the head that names it. After the fork epoch both duties of an epoch have the same root.
    /// The fork epoch's PTC duties have the last block before the fork, the root of the attester
    /// duties of the epoch after it.
    let checkPtcRoot (now: Epoch) (epoch: Epoch) (root: Root) =
        lock gate (fun () ->
            let check e =
                match ptcDuties.TryGetValue e with
                // Also an answer with no duty: a reorg may give a key of this VC
                // a seat. Not the entry stored while no key was active (no root).
                | true, d when d.DependentRoot <> Root.Zero && d.DependentRoot <> root ->
                    if staleEpochs.Add e then
                        log.Info $"epoch {e}: dependent root changed; PTC duties will be fetched again"
                | _ -> ()

            if epoch = now + 1UL && isForkEpoch now then
                check now

            if not (isForkEpoch epoch) then
                check epoch)

    member _.Events = events

    /// The slots that hold a payload-available signal.
    member internal _.SignalSlots = lock gate (fun () -> List.ofSeq available.Keys)

    /// The duty extension the scheduler runs.
    member _.Extension: DutyExtension =
        { DutyExtension.empty ModuleNames.Gloas with
            Topics = [ "execution_payload_available" ]
            OnEvent =
                fun ev ->
                    if ev.Event = "execution_payload_available" then
                        match Json.decodeString Decoders.payloadAvailable ev.Data with
                        | Ok(struct (slot, _)) ->
                            // Only for the clock's slot plus or minus 1, as head events: the
                            // prune drops past slots only, so a far slot would stay for good.
                            match clock.CurrentSlot with
                            | ValueSome now when slot + 1UL >= now && slot <= now + 1UL ->
                                (availableSignal slot).TrySetResult() |> ignore
                            | now ->
                                log.Debug
                                    $"execution_payload_available event for slot {slot}, not within one slot of the clock's slot {now}; ignored"
                        | Error e -> log.Warn $"execution_payload_available event: {e}"
            OnHead =
                fun ev ->
                    let epoch = spec.EpochOf ev.Slot
                    checkPtcRoot epoch epoch ev.PreviousDutyDependentRoot
                    checkPtcRoot epoch (epoch + 1UL) ev.CurrentDutyDependentRoot
            OnDependentRoot =
                fun epoch root ->
                    match clock.CurrentSlot with
                    | ValueSome now -> checkPtcRoot (spec.EpochOf now) epoch root
                    | ValueNone -> ()
            PrepareEpochs =
                fun view epoch ct ->
                    holding prepareGate ct (fun () ->
                        task {
                            for e in [ epoch; epoch + 1UL ] do
                                if gloasAt e then
                                    // Not the fork epoch's during the epoch before: no node has them yet.
                                    do! ensurePtc e false ct

                                    if settings.ProposerPreferences then
                                        do! sendPreferences view e ct

                            lock gate (fun () ->
                                for old in List.ofSeq ptcDuties.Keys do
                                    if old + 2UL < epoch then
                                        ptcDuties.Remove old |> ignore
                                        ptcVersion.Remove old |> ignore

                                for old in List.ofSeq ptcFailedAt.Keys do
                                    if old + 2UL < epoch then
                                        ptcFailedAt.Remove old |> ignore

                                for s in List.ofSeq available.Keys do
                                    if spec.EpochOf s + 2UL < epoch then
                                        available.Remove s |> ignore

                                preferencesSent.RemoveWhere(fun struct (s, _) -> spec.EpochOf s + 2UL < epoch)
                                |> ignore

                                for struct (s, _) as key in List.ofSeq preferencesRefused.Keys do
                                    if spec.EpochOf s + 2UL < epoch then
                                        preferencesRefused.Remove key |> ignore

                                for old in List.ofSeq preferenceDuties.Keys do
                                    if old + 2UL < epoch then
                                        preferenceDuties.Remove old |> ignore)
                        })
                    :> Task
            RunSlot =
                fun _ slot ct ->
                    let epoch = spec.EpochOf slot

                    if gloasAt epoch then
                        // Duties not there at the slot start: the fork epoch's, which no node
                        // serves earlier, or a VC that just started. Fetched now, so a seat in
                        // this slot is known before the vote.
                        let duties: Task =
                            if lock gate (fun () -> not (ptcDuties.ContainsKey epoch)) then
                                ensurePtcAtSlot slot ct :> Task
                            else
                                Task.CompletedTask

                        payloadAttest slot duties ct :> Task
                    else
                        Task.CompletedTask
            Propose = fun _ d ct -> if gloasAt (spec.EpochOf d.Slot) then ValueSome(propose d ct) else ValueNone
        }
