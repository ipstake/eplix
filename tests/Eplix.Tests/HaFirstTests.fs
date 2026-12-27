/// Two VCs with modules.tee.ha_peer on one group of runners: which member each VC asks first
/// for a duty the runners protect, and who completes it.
module Eplix.Tests.HaFirstTests

open System
open System.Collections.Concurrent
open System.Threading
open System.Threading.Tasks
open Expecto
open Eplix
open Eplix.Backend.Tee
open Eplix.Tests.TestUtil
open Eplix.Tests.ThresholdTests
open Eplix.Tests.FakeBeaconNode
open Eplix.Tests.SchedulerTests

/// A runner both VCs reach: it signs the first message it gets per duty kind, repeats that
/// signature for the same message and refuses any other, as tee-signer does with ha_peer.
type private Runner(index: uint64, share: byte[]) =
    let gate = obj ()
    let signed = Collections.Generic.Dictionary<DutyKind, Root>()
    member _.Index = index
    member _.Share = share

    member _.Answer(req: SignRequest) : SignOutcome =
        lock gate (fun () ->
            match signed.TryGetValue req.Duty.Kind with
            | true, r when r <> req.SigningRoot -> Refused(LostToPeer $"r{index}: already signed")
            | _ ->
                signed[req.Duty.Kind] <- req.SigningRoot
                partialOf index share req)

/// How one VC reaches one runner: runs before the runner answers. A value is the member's
/// outcome instead of the runner's answer.
type private Link = SignRequest -> CancellationToken -> Task<SignOutcome voption>

let private direct: Link = fun _ _ -> Task.FromResult ValueNone
let private answers (o: SignOutcome) : Link = fun _ _ -> Task.FromResult(ValueSome o)

/// Waits for `t`, then passes the request on; the member's token does not end the wait.
let private after (t: Task) : Link =
    fun _ _ ->
        task {
            do! t
            return ValueNone
        }

/// A member that never answers before its token ends.
let private silent: Link =
    fun _ ct ->
        task {
            try
                do! Task.Delay(Timeout.Infinite, ct)
            with :? OperationCanceledException ->
                ()

            return ValueSome(Failed SignFailure.Timeout)
        }

type private Vc =
    {
        Group: Backend
        /// The share indices asked, in order.
        Asked: ConcurrentQueue<uint64>
        Lines: ConcurrentQueue<string>
    }

let private longWait = TimeSpan.FromSeconds 20.0

let private allDuties =
    { caps with
        Duties =
            set
                [
                    DutyKind.Attestation
                    DutyKind.Block
                    DutyKind.PayloadAttestation
                    DutyKind.PayloadEnvelope
                    DutyKind.RandaoReveal
                    DutyKind.AggregationSlot
                    DutyKind.SyncCommitteeMessage
                ]
    }

type private Setup =
    {
        /// How long the VC waits for the member that decides; none turns ha_peer off.
        Wait: TimeSpan voption
        Out: uint64 -> bool
        /// Whether the key may still sign.
        MaySign: unit -> bool
        /// Runs on the thread that writes a log line, after the line is in Lines.
        OnLine: string -> unit
        Budget: TimeSpan
        Link: uint64 -> Link
        /// Ends when the request to a runner goes out: the wait for a free connection.
        Queue: uint64 -> Task
        /// The members in the order of this VC's config.
        Order: Runner list -> Runner list
    }

let private plain =
    {
        Wait = ValueSome longWait
        Out = fun _ -> false
        MaySign = fun () -> true
        OnLine = ignore
        Budget = TimeSpan.FromSeconds 60.0
        Link = fun _ -> direct
        Queue = fun _ -> Task.CompletedTask
        Order = id
    }

let private vcNamed (prefix: string) (key: PubKey) (m: int) (runners: Runner list) (s: Setup) : Vc =
    let asked = ConcurrentQueue<uint64>()
    let log, lines = Log.memory ()

    let members =
        [
            for r in s.Order runners ->
                {
                    Backend =
                        {
                            Name = $"{prefix} r{r.Index}"
                            Capabilities = allDuties
                            Keys =
                                fun _ ->
                                    Task.FromResult
                                        [
                                            {
                                                Key = key
                                                Share = ValueSome(struct (r.Index, pk r.Share))
                                            }
                                        ]
                            Health = fun _ -> Task.FromResult Up
                            Sign =
                                fun req ct ->
                                    asked.Enqueue r.Index

                                    task {
                                        match! s.Link r.Index req ct with
                                        | ValueSome o -> return o
                                        | ValueNone -> return r.Answer req
                                    }
                            Dispose = fun () -> ValueTask.CompletedTask
                        }
                    Index = r.Index
                    Budget = s.Budget
                }
        ]

    let group =
        match s.Wait with
        | ValueSome wait ->
            Threshold.createFirst
                {
                    Wait = wait
                    Out = s.Out
                    MaySign = fun _ -> s.MaySign()
                    Sign =
                        fun index sent req ct ->
                            task {
                                do! s.Queue index
                                sent ()
                                let x = members |> List.find (fun x -> x.Index = index)
                                return! x.Backend.Sign req ct
                            }
                }
                "pair"
                m
                members
                TimeProvider.System
                { log with
                    Write =
                        fun level line ->
                            log.Write level line
                            s.OnLine line
                }
        | ValueNone -> Threshold.create "pair" m members TimeProvider.System log

    group.Keys CancellationToken.None |> fun t -> t.Wait()

    {
        Group = group
        Asked = asked
        Lines = lines
    }

let private vc = vcNamed "tee"

let private runners (seed: int) (m: int) (n: int) =
    let secret, shares = shamir seed m [ 1UL .. uint64 n ]
    pk secret, [ for i, s in shares -> Runner(i, s) ]

let private vote (b: int) =
    Duty.Attestation
        {
            Slot = 9UL
            Index = 0UL
            BeaconBlockRoot = root b
            Source = { Epoch = 0UL; Root = root 4 }
            Target = { Epoch = 1UL; Root = root 5 }
        }

let private blockOf (b: int) =
    Duty.Block
        {
            Slot = 9UL
            ProposerIndex = 1UL
            ParentRoot = root 1
            StateRoot = root 2
            BodyRoot = root b
        }

let private ptc (b: int) =
    Duty.PayloadAttestation
        {
            BeaconBlockRoot = root b
            Slot = 9UL
            PayloadPresent = true
            BlobDataAvailable = true
        }

let private isLost (o: SignOutcome) =
    match o with
    | Refused(LostToPeer _) -> true
    | _ -> false

let private isSlashable (o: SignOutcome) =
    match o with
    | Refused(Slashable _) -> true
    | _ -> false

let private signDeadline (v: Vc) (req: SignRequest) =
    (v.Group.Sign req CancellationToken.None).WaitAsync(TimeSpan.FromSeconds 30.0)

let private far (key: PubKey) (duty: Duty) =
    { request key duty with
        Deadline = DateTimeOffset.UtcNow.AddMinutes 2.0
    }

/// Waits up to 10 s for a condition that another task makes true.
let private eventually (what: string) (cond: unit -> bool) =
    task {
        let sw = Diagnostics.Stopwatch.StartNew()

        while not (cond ()) && sw.Elapsed < TimeSpan.FromSeconds 10.0 do
            do! Task.Delay 5

        Expect.isTrue (cond ()) what
    }

/// Never two different messages with a group signature, and nothing that would halt a key.
let private safe (key: PubKey) (reqs: SignRequest list) (outcomes: SignOutcome list) =
    let completed =
        List.zip reqs outcomes
        |> List.filter (fun (r, o) -> verifies key r o)
        |> List.map (fun (r, _) -> r.SigningRoot)
        |> List.distinct

    Expect.isLessThanOrEqual completed.Length 1 "never two messages for one duty"
    Expect.isFalse (outcomes |> List.exists isSlashable) $"no key halts: %A{outcomes}"

let private lostText = Refused(LostToPeer "r: SC_ERR_SLASH_TARGET")

[<Tests>]
let tests =
    testList
        "ha first signer"
        [
            for name, duty in
                [
                    "attestation", vote
                    "block", blockOf
                    "PTC vote", ptc
                    "payload envelope",
                    (fun b ->
                        Duty.PayloadEnvelope(
                            9UL,
                            {
                                Schema = Ssz.Uint 8
                                Value = Ssz.U(uint64 b)
                            }
                        ))
                ] do
                testT $"3 of 4, two VCs, different messages: exactly one completes the {name}" (fun () ->
                    task {
                        // Each VC's link to its far runners passes the request on only once the
                        // peer has marked them, or is done: asked all at once, r1 and r2 sign for
                        // A and r3 and r4 for B, two each.
                        let key, rs = runners 7001 3 4
                        let marked = [ for _ in 1..4 -> TaskCompletionSource() ]
                        let doneA, doneB = TaskCompletionSource(), TaskCompletionSource()

                        let near (i: uint64) : Link =
                            fun req _ ->
                                task {
                                    let o = rs[int i - 1].Answer req
                                    marked[int i - 1].TrySetResult() |> ignore
                                    return ValueSome o
                                }

                        let farther (i: uint64) (peer: TaskCompletionSource) =
                            after (Task.WhenAny(marked[int i - 1].Task, peer.Task))

                        let a =
                            vc
                                key
                                3
                                rs
                                { plain with
                                    Link = fun i -> if i <= 2UL then near i else farther i doneB
                                }

                        let b =
                            vc
                                key
                                3
                                rs
                                { plain with
                                    Link = fun i -> if i > 2UL then near i else farther i doneA
                                }

                        let ra, rb = far key (duty 1), far key (duty 2)

                        let run (v: Vc) (r: SignRequest) (d: TaskCompletionSource) =
                            task {
                                let! o = signDeadline v r
                                d.TrySetResult() |> ignore
                                return o
                            }

                        let ta, tb = run a ra doneA, run b rb doneB
                        let! oa = ta
                        let! ob = tb
                        safe key [ ra; rb ] [ oa; ob ]
                        Expect.isTrue (verifies key ra oa) $"A has r1 first and completes: {oa.Describe}"
                        Expect.isTrue (isLost ob) $"B lost it: {ob.Describe}"
                        Expect.equal (List.ofSeq b.Asked) [ 1UL ] "B asked r1 only"
                    })

            for m, n in [ 3, 4; 2, 3; 4, 6; 3, 5 ] do
                testT $"{m} of {n}, two VCs, random delays: exactly one completes, and it asks every member" (fun () ->
                    task {
                        for seed in 1..40 do
                            let key, rs = runners (7100 + seed) m n

                            let delayed (v: int) =
                                let rnd = Random(seed * 10 + v)
                                let ms = [| for _ in 0..n -> rnd.Next(0, 6) |]

                                { plain with
                                    Link = fun i -> after (Task.Delay ms[int i])
                                    Order = if v = 1 then id else List.rev
                                }

                            let a, b = vc key m rs (delayed 1), vc key m rs (delayed 2)
                            let ra, rb = far key (vote 1), far key (vote 2)
                            let ta, tb = signDeadline a ra, signDeadline b rb
                            let! oa = ta
                            let! ob = tb
                            safe key [ ra; rb ] [ oa; ob ]
                            let wins = [ a, verifies key ra oa, ob; b, verifies key rb ob, oa ]
                            let won = wins |> List.filter (fun (_, w, _) -> w)
                            Expect.equal won.Length 1 $"seed {seed}: one completes: {oa.Describe} / {ob.Describe}"
                            let v, _, other = won.Head
                            Expect.isTrue (isLost other) $"seed {seed}: the other lost it: {other.Describe}"

                            Expect.equal
                                (List.sort (List.ofSeq v.Asked))
                                [ 1UL .. uint64 n ]
                                "every member gets the message, so the marks stay level"
                    })

            testT "3 of 4, the same message from both VCs: both complete" (fun () ->
                task {
                    let key, rs = runners 7201 3 4
                    let a, b = vc key 3 rs plain, vc key 3 rs { plain with Order = List.rev }
                    let req = far key (vote 1)
                    let ta, tb = signDeadline a req, signDeadline b req
                    let! oa = ta
                    let! ob = tb
                    Expect.isTrue (verifies key req oa) $"A: {oa.Describe}"
                    Expect.isTrue (verifies key req ob) $"B: {ob.Describe}"
                })

            testT "first member signs: the others are asked only then, at once" (fun () ->
                task {
                    let key, rs = runners 7301 3 4
                    let first, rest = TaskCompletionSource(), TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Link = fun i -> after (if i = 1UL then first.Task else rest.Task)
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! Task.Delay 50
                    Expect.equal (List.ofSeq v.Asked) [ 1UL ] "only r1 is asked"
                    first.SetResult()

                    do!
                        eventually "r2, r3 and r4 are asked together, none waits for another" (fun () ->
                            v.Asked.Count = 4)

                    Expect.isFalse t.IsCompleted "no answer yet"
                    rest.SetResult()
                    let! o = t
                    Expect.isTrue (verifies key req o) o.Describe
                })

            testT
                "first member lost to the peer: the group is lost, no other member is asked, the key is kept"
                (fun () ->
                    task {
                        let key, rs = runners 7302 3 4

                        let v =
                            vc
                                key
                                3
                                rs
                                { plain with
                                    Link = fun i -> if i = 1UL then answers lostText else direct
                                }

                        let! o = signDeadline v (far key (vote 1))
                        Expect.isTrue (isLost o) o.Describe
                        do! Task.Delay 30
                        Expect.equal (List.ofSeq v.Asked) [ 1UL ] "r1 only"
                    })

            for what, o in
                [
                    "no answer", Failed SignFailure.Timeout
                    "connection error", Failed(Transport "connection refused")
                    "unavailable", Failed(Unavailable "not ready")
                    "gone", Failed(Gone "log lost")
                    "internal error", Failed(Internal "storage")
                    "not ready", Refused(Refusal.NotReadyUntil ValueNone)
                    "floor wait", Refused(Refusal.NotReadyUntil(ValueSome 13UL))
                    "policy denial", Refused(PolicyDenied "rate limited")
                    // A runner without the fork in its schedule: another domain, or no Gloas kinds.
                    "domain mismatch", Refused DomainMismatch
                    "fork policy", Refused(PolicyDenied "SC_ERR_POLICY_FORK")
                    "unknown key", Refused UnknownKey
                ] do
                testT $"first member: {what}: the next member decides" (fun () ->
                    task {
                        let key, rs = runners 7303 3 4

                        let link2 lost : uint64 -> Link =
                            fun i ->
                                if i = 1UL then answers o
                                elif i = 2UL && lost then answers lostText
                                else direct

                        let v = vc key 3 rs { plain with Link = link2 true }
                        let! got = signDeadline v (far key (vote 1))
                        Expect.isTrue (isLost got) $"r2 decides: {got.Describe}"
                        do! Task.Delay 30
                        Expect.equal (List.ofSeq v.Asked) [ 1UL; 2UL ] "r1, then r2, no other"

                        let w = vc key 3 rs { plain with Link = link2 false }
                        let req = far key (vote 1)
                        let! got = signDeadline w req
                        Expect.isTrue (verifies key req got) $"the other three sign: {got.Describe}"
                        Expect.equal (List.ofSeq w.Asked |> List.take 2) [ 1UL; 2UL ] "r2 after r1"
                    })

            // At a fork: runners whose fork schedule was not updated refuse every message of the new
            // fork. One of four leaves 3 of 4; two of four leave no quorum, whatever their index.
            for what, refusal in
                [
                    "domain mismatch", DomainMismatch
                    "fork policy", PolicyDenied "SC_ERR_POLICY_FORK"
                ] do
                for late in [ [ 1UL ]; [ 4UL ]; [ 1UL; 2UL ]; [ 3UL; 4UL ] ] do
                    let names = String.Join(" and ", late |> List.map (fun i -> $"r{i}"))

                    testT $"3 of 4, {names} without the fork ({what}): signed only with 3 left" (fun () ->
                        task {
                            for ha in [ true; false ] do
                                let key, rs = runners 7304 3 4

                                let v =
                                    vc
                                        key
                                        3
                                        rs
                                        { plain with
                                            Wait = if ha then ValueSome longWait else ValueNone
                                            Link =
                                                fun i ->
                                                    if List.contains i late then answers (Refused refusal) else direct
                                        }

                                for duty in [ vote 1; Duty.RandaoReveal 1UL ] do
                                    let req = far key duty
                                    let! o = signDeadline v req

                                    if late.Length = 1 then
                                        Expect.isTrue (verifies key req o) $"ha_peer {ha}: signed: {o.Describe}"
                                    else
                                        Expect.isFalse o.IsSigned $"ha_peer {ha}: no quorum: {o.Describe}"
                                        // No halt: the key signs again once the runners have the fork.
                                        Expect.isFalse (isSlashable o) $"ha_peer {ha}: not slashable: {o.Describe}"
                        })

            testT "first member's failure is logged as a member's failure" (fun () ->
                task {
                    let key, rs = runners 7304 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Link = fun i -> if i = 1UL then answers (Failed(Transport "refused")) else direct
                            }

                    let! _ = signDeadline v (far key (vote 1))
                    let lines = memberLines v.Lines
                    Expect.equal lines.Length 1 $"one line: %A{lines}"
                    Expect.stringContains lines.Head "tee r1 did not sign the attestation" "the member"
                })

            testT
                "first member: another slashing refusal stops the group at once and comes back as slashable"
                (fun () ->
                    task {
                        let key, rs = runners 7305 3 4

                        let v =
                            vc
                                key
                                3
                                rs
                                { plain with
                                    Link =
                                        fun i ->
                                            if i = 1UL then
                                                answers (Refused(Slashable "r1: SC_ERR_SLASH_SOURCE_GT_TARGET"))
                                            else
                                                direct
                                }

                        let! o = signDeadline v (far key (vote 1))
                        Expect.isTrue (isSlashable o) o.Describe
                        do! Task.Delay 30
                        Expect.equal (List.ofSeq v.Asked) [ 1UL ] "no other member is asked"
                    })

            testT "a member known to be out is skipped without a wait, and asked with the rest" (fun () ->
                task {
                    let key, rs = runners 7306 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Out = fun i -> i = 1UL
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let req = far key (vote 1)
                    let sw = Diagnostics.Stopwatch.StartNew()
                    let! o = signDeadline v req
                    Expect.isTrue (verifies key req o) o.Describe
                    Expect.isLessThan sw.Elapsed (TimeSpan.FromSeconds 10.0) "not the 20 s wait"
                    let asked = List.ofSeq v.Asked
                    Expect.equal asked.Head 2UL "r2 decides"
                    Expect.equal (List.sort asked) [ 1UL .. 4UL ] "r1 is asked too, once r2 has signed"
                })

            testT "fewer than m members can sign: no runner is asked, so the peer can sign the duty" (fun () ->
                task {
                    let key, rs = runners 7307 3 4

                    let a =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Out = fun i -> i > 1UL
                                Budget = TimeSpan.FromMilliseconds 200.0
                            }

                    let! oa = signDeadline a (far key (vote 1))

                    Expect.isTrue
                        (match oa with
                         | Failed(Unavailable _) -> true
                         | _ -> false)
                        oa.Describe

                    Expect.isEmpty a.Asked "r1 keeps no mark of a message that cannot complete"
                    let b = vc key 3 rs plain
                    let rb = far key (vote 2)
                    let! ob = signDeadline b rb
                    Expect.isTrue (verifies key rb ob) $"the peer completes: {ob.Describe}"
                })

            testT "members that come back within the budget get the request" (fun () ->
                task {
                    let key, rs = runners 7308 3 4
                    let mutable out = true

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Out = fun i -> Volatile.Read &out && i > 1UL
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! Task.Delay 60
                    Expect.isEmpty v.Asked "waits"
                    Volatile.Write(&out, false)
                    let! o = t
                    Expect.isTrue (verifies key req o) o.Describe
                })

            testT "3 of 4, first member down for both VCs: the next one decides, one VC completes" (fun () ->
                task {
                    for seed in 1..20 do
                        let key, rs = runners (7400 + seed) 3 4

                        let s (v: int) =
                            let rnd = Random(seed * 10 + v)
                            let ms = [| for _ in 0..4 -> rnd.Next(0, 6) |]

                            { plain with
                                Link =
                                    fun i ->
                                        if i = 1UL then
                                            answers (Failed(Transport "refused"))
                                        else
                                            after (Task.Delay ms[int i])
                            }

                        let a, b = vc key 3 rs (s 1), vc key 3 rs (s 2)
                        let ra, rb = far key (blockOf 1), far key (blockOf 2)
                        let ta, tb = signDeadline a ra, signDeadline b rb
                        let! oa = ta
                        let! ob = tb
                        safe key [ ra; rb ] [ oa; ob ]

                        Expect.isTrue
                            (verifies key ra oa <> verifies key rb ob)
                            $"seed {seed}: one completes: {oa.Describe} / {ob.Describe}"
                })

            testT "3 of 4, first member silent for both VCs: the next one decides after the wait" (fun () ->
                task {
                    let key, rs = runners 7501 3 4

                    let s =
                        { plain with
                            Wait = ValueSome(TimeSpan.FromMilliseconds 100.0)
                            Link = fun i -> if i = 1UL then silent else direct
                        }

                    let a, b = vc key 3 rs s, vc key 3 rs s
                    let ra, rb = far key (vote 1), far key (vote 2)
                    let sw = Diagnostics.Stopwatch.StartNew()
                    let ta, tb = signDeadline a ra, signDeadline b rb
                    let! oa = ta
                    let! ob = tb
                    Expect.isLessThan sw.Elapsed (TimeSpan.FromSeconds 10.0) "the wait, not the member's 60 s budget"
                    safe key [ ra; rb ] [ oa; ob ]
                    Expect.isTrue (verifies key ra oa <> verifies key rb ob) $"{oa.Describe} / {ob.Describe}"

                    Expect.isTrue
                        (Seq.append a.Lines b.Lines |> Seq.exists (fun l -> l.Contains "tee r1 gave no answer"))
                        "the log says why the next member was asked"
                })

            testT "first member slow, signs after the wait: its late partial counts" (fun () ->
                task {
                    let key, rs = runners 7502 3 4
                    let late = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 50.0)
                                Link =
                                    fun i ->
                                        if i = 1UL then after late.Task
                                        elif i = 4UL then answers (Failed(Transport "refused"))
                                        else direct
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! eventually "every member is asked" (fun () -> v.Asked.Count = 4)
                    do! Task.Delay 30
                    Expect.isFalse t.IsCompleted "r2 and r3 are not enough"
                    late.SetResult()
                    let! o = t
                    Expect.isTrue (verifies key req o) $"r1, r2 and r3: {o.Describe}"
                })

            testT "a late answer from the first member does not take the decision back from the next" (fun () ->
                task {
                    // A holds a late partial of r1, B got r2: B must win, whatever r1 said late.
                    let key, rs = runners 7503 3 4
                    let release1, release2 = TaskCompletionSource(), TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromSeconds 5.0)
                                Link =
                                    fun i ->
                                        if i = 1UL then after release1.Task
                                        elif i = 2UL then after release2.Task
                                        else direct
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r2 is asked after the wait" (fun () -> v.Asked.Count = 2)
                    release1.SetResult()
                    do! Task.Delay 50
                    Expect.equal v.Asked.Count 2 "r1's late signature asks no one"
                    let! _ = signDeadline (vc key 3 (List.tail rs) plain) (far key (vote 2))
                    release2.SetResult()
                    let! o = t
                    Expect.isTrue (isLost o) $"r2 signed for the peer: {o.Describe}"
                    Expect.equal v.Asked.Count 2 "no other member is asked"
                })

            testT "only one VC cannot reach the first member: never two messages, no halt" (fun () ->
                task {
                    let mutable completed = 0

                    for seed in 1..60 do
                        let key, rs = runners (7600 + seed) 3 4

                        let s (v: int) =
                            let rnd = Random(seed * 10 + v)
                            let ms = [| for _ in 0..4 -> rnd.Next(0, 6) |]

                            { plain with
                                Link =
                                    fun i ->
                                        if v = 1 && i = 1UL then
                                            answers (Failed(Transport "refused"))
                                        else
                                            after (Task.Delay ms[int i])
                            }

                        let a, b = vc key 3 rs (s 1), vc key 3 rs (s 2)
                        let ra, rb = far key (vote 1), far key (vote 2)
                        let ta, tb = signDeadline a ra, signDeadline b rb
                        let! oa = ta
                        let! ob = tb
                        safe key [ ra; rb ] [ oa; ob ]

                        if verifies key ra oa || verifies key rb ob then
                            completed <- completed + 1

                    // Not asserted beyond this: a duty can be lost here.
                    Expect.isGreaterThan completed 0 "some duties complete"
                })

            testT "peer down: the other VC completes, alone with every runner" (fun () ->
                task {
                    for m, n in [ 2, 3; 3, 4 ] do
                        let key, rs = runners 7701 m n
                        let v = vc key m rs plain

                        for duty in [ vote 1; blockOf 1; ptc 1 ] do
                            let req = far key duty
                            let! o = signDeadline v req
                            Expect.isTrue (verifies key req o) $"{m} of {n}: {o.Describe}"
                })

            testT "duties without a conflict go to every member at once with ha_peer on" (fun () ->
                task {
                    let key, rs = runners 7801 3 4
                    let hold = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Link = fun _ -> after hold.Task
                            }

                    let duties =
                        [
                            Duty.RandaoReveal 3UL
                            Duty.AggregationSlot 9UL
                            Duty.SyncCommitteeMessage(9UL, root 3)
                        ]

                    let calls = [ for d in duties -> signDeadline v (far key d) ]
                    do! eventually "all 12 calls are out before any answer" (fun () -> v.Asked.Count = 12)
                    hold.SetResult()

                    for c in calls do
                        let! o = c
                        Expect.isTrue o.IsSigned o.Describe
                })

            testT "ha_peer off: every duty still goes to every member at once" (fun () ->
                task {
                    let key, rs = runners 7802 3 4
                    let hold = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueNone
                                Link = fun _ -> after hold.Task
                            }

                    let calls = [ for d in [ vote 1; blockOf 1; ptc 1 ] -> signDeadline v (far key d) ]
                    do! eventually "all 12 calls are out before any answer" (fun () -> v.Asked.Count = 12)
                    hold.SetResult()

                    for c in calls do
                        let! o = c
                        Expect.isTrue o.IsSigned o.Describe
                })

            testT "the caller's cancel ends the wait and leaves the member that was asked running" (fun () ->
                task {
                    let key, rs = runners 7901 3 4
                    let hold = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Link = fun _ -> after hold.Task
                            }

                    use cts = new CancellationTokenSource()
                    let req = far key (vote 1)
                    let t = v.Group.Sign req cts.Token
                    cts.Cancel()
                    let! o = t.WaitAsync(TimeSpan.FromSeconds 10.0)
                    Expect.equal o (Failed SignFailure.Timeout) "timed out"
                    hold.SetResult()
                    Expect.equal (List.ofSeq v.Asked) [ 1UL ] "r1 only"
                })

            testT
                "tee module: ha_peer asks the lowest share index first, and passes over a runner that cannot sign"
                (fun () ->
                    task {
                        let make (haPeer: bool) =
                            task {
                                // The config lists the members in another order than their share indices.
                                let change (s: TeeModule.Settings) =
                                    { s with
                                        HaPeer = haPeer
                                        HaFirstWait = longWait
                                        Groups =
                                            [
                                                {
                                                    Threshold = 2
                                                    Members = [ "r3", 3UL; "r2", 2UL; "r1", 1UL ]
                                                }
                                            ]
                                    }

                                let set, runners, keys, _ = Eplix.Tests.TeeTests.teeSetWith change Log.none
                                let! found, _ = set.Discover CancellationToken.None

                                for x in set.Endpoints do
                                    do! x.PollHealth CancellationToken.None

                                let key = pk (fst keys.Head)
                                return set, runners, key, (Map.ofList found)[key]
                            }

                        let calls (rs: Eplix.Tests.TeeTests.FakeRunner list) = [ for r in rs -> r.SignCalls ]

                        let refuse (r: Eplix.Tests.TeeTests.FakeRunner) =
                            r.Behave(fun p ->
                                if p.Length = 0 then
                                    ValueNone
                                else
                                    ValueSome(
                                        Reply.Refused
                                            {
                                                Code = Wire.Status.SlashTarget
                                                Detail = ""
                                            }
                                    ))

                        let! _, rs, key, group = make true
                        let req = far key (vote 1)
                        refuse rs[0]
                        let! o = group.Sign req CancellationToken.None
                        Expect.isTrue (isLost o) $"r1 decides: {o.Describe}"
                        Expect.equal (calls rs) [ 1; 0; 0 ] "r1 only"

                        let! set, rs, key, group = make true
                        let req = far key (vote 1)
                        rs[0].SetHealth """{"protocol":2,"ready":false}"""

                        for x in set.Endpoints do
                            do! x.PollHealth CancellationToken.None

                        refuse rs[1]
                        let! o = group.Sign req CancellationToken.None
                        Expect.isTrue (isLost o) $"r2 decides, r1 reports ready false: {o.Describe}"
                        Expect.equal (calls rs) [ 0; 1; 0 ] "r2 only"

                        let! _, rs, key, group = make true
                        rs[0].ConnectionsUp <- 0
                        rs[1].ConnectionsUp <- 0
                        let! o = group.Sign (far key (vote 1)) CancellationToken.None
                        Expect.isFalse o.IsSigned "one runner up is not enough"
                        Expect.equal (calls rs) [ 0; 0; 0 ] "so r3 is not asked"

                        let! _, rs, key, group = make false
                        let req = far key (vote 1)

                        for r in rs do
                            r.Expect req

                        let! o = group.Sign req CancellationToken.None
                        Expect.isTrue o.IsSigned o.Describe
                        do! eventually "ha_peer off: all three asked" (fun () -> calls rs = [ 1; 1; 1 ])
                    })

            // Holds the group's reader while other answers arrive: it logs a partial whose index
            // is not the member's on the reader's thread, and the test releases answers in that
            // line's hook. A member's own failure line is written after its answer is in the channel.
            for what, asked, expected in
                [
                    "lost to the peer, a slashable refusal behind it", 3, "slashable"
                    "lost to the peer, in the channel when its time ends", 3, "lost"
                ] do
                testT $"the deciding member's answer: {what}" (fun () ->
                    task {
                        let key, rs = runners 8001 3 4
                        let slashable = expected = "slashable"
                        let release = [ for _ in 0..4 -> TaskCompletionSource() ]
                        let written = [ for _ in 0..4 -> new ManualResetEventSlim(false) ]
                        let wait = TimeSpan.FromMilliseconds 300.0

                        let onLine (l: string) =
                            for i in 1..4 do
                                if l.Contains $"tee r{i} did not sign" then
                                    written[i].Set()

                            if l.Contains "returned a partial for index 9" then
                                release[3].SetResult()
                                Expect.isTrue (written[3].Wait 10_000) "r3's answer is in the channel"

                                if slashable then
                                    release[2].SetResult()
                                    Expect.isTrue (written[2].Wait 10_000) "then r2's"
                                else
                                    Thread.Sleep(wait + wait)

                        let v =
                            vc
                                key
                                3
                                rs
                                { plain with
                                    Wait = ValueSome wait
                                    OnLine = onLine
                                    Link =
                                        fun i req _ ->
                                            task {
                                                if i < 4UL then
                                                    do! release[int i].Task

                                                return
                                                    ValueSome(
                                                        match i with
                                                        | 1UL -> Partial(9UL, sign rs[0].Share req.SigningRoot)
                                                        | 2UL -> Refused(Slashable "SURROUND")
                                                        | 3UL -> lostText
                                                        | _ -> rs[3].Answer req
                                                    )
                                            }
                                }

                        let t = signDeadline v (far key (vote 1))
                        do! eventually "r3 decides" (fun () -> v.Asked.Count = 3)
                        release[1].SetResult()
                        let! o = t
                        Expect.isTrue (if slashable then isSlashable o else isLost o) $"{expected}: {o.Describe}"
                        Expect.equal v.Asked.Count asked "r4 is not asked"
                    })

            for what, state in
                [
                    "halted", ValueSome(KeyState.Halted "test")
                    "draining", ValueSome KeyState.Draining
                    "removed", ValueSome KeyState.Removed
                ] do
                testT $"key {what} while a member decides: no other member is asked" (fun () ->
                    task {
                        // Per way to the next send: r1's answer after the state change, or its silence.
                        for step in [ "signs"; "fails"; "slow" ] do
                            let secret, shares = shamir 8100 3 [ 1UL .. 4UL ]
                            let key = pk secret
                            let rs = [ for i, s in shares -> Runner(i, s) ]
                            let registry = KeyRegistry()
                            let hold = TaskCompletionSource()

                            let v =
                                vc
                                    key
                                    3
                                    rs
                                    { plain with
                                        Wait =
                                            ValueSome(
                                                if step = "slow" then TimeSpan.FromMilliseconds 300.0 else longWait
                                            )
                                        MaySign = fun () -> KeyRules.allowed registry (request key (vote 1))
                                        Link =
                                            fun i ->
                                                if i > 1UL then
                                                    direct
                                                else
                                                    match step with
                                                    | "signs" -> after hold.Task
                                                    | "slow" -> silent
                                                    | _ ->
                                                        fun _ _ ->
                                                            task {
                                                                do! hold.Task
                                                                return ValueSome(Failed(Transport "refused"))
                                                            }
                                    }

                            registry.Add(key, v.Group) |> ignore
                            registry.SetState(key, KeyState.Active)
                            let t = signDeadline v (far key (vote 1))
                            do! eventually "r1 is asked" (fun () -> v.Asked.Count = 1)
                            registry.SetState(key, state.Value)
                            hold.SetResult()
                            let! o = t

                            Expect.equal
                                o
                                (Refused(PolicyDenied "key is not active"))
                                $"r1 {step}: the pipeline's refusal"

                            do! Task.Delay 30
                            Expect.equal (List.ofSeq v.Asked) [ 1UL ] $"r1 {step}: no other member"
                    })

            testT "key halted during the wait for m members: no member is asked" (fun () ->
                task {
                    let key, rs = runners 8201 3 4
                    let mutable out, may = true, true

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Out = fun i -> Volatile.Read &out && i > 1UL
                                MaySign = fun () -> Volatile.Read &may
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! Task.Delay 40
                    Volatile.Write(&may, false)
                    Volatile.Write(&out, false)
                    let! o = t
                    Expect.equal o (Refused(PolicyDenied "key is not active")) "refused"
                    Expect.isEmpty v.Asked "no member"
                })

            testT "key halted, and a slashable refusal of an earlier member: slashable wins" (fun () ->
                task {
                    let key, rs = runners 8202 3 4
                    let mutable may = true
                    let late = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 200.0)
                                MaySign = fun () -> Volatile.Read &may
                                Link =
                                    fun i ->
                                        fun _ ct ->
                                            task {
                                                if i = 1UL then
                                                    do! late.Task
                                                    return ValueSome(Refused(Slashable "SURROUND"))
                                                else
                                                    return! silent Unchecked.defaultof<_> ct
                                            }
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r2 decides" (fun () -> v.Asked.Count = 2)
                    Volatile.Write(&may, false)
                    late.SetResult()
                    let! o = t
                    Expect.isTrue (isSlashable o) o.Describe
                })

            for what, r2 in
                [
                    "a policy denial", Refused(PolicyDenied "forbidden")
                    "a connection error", Failed(Transport "refused")
                ] do
                testT
                    $"one VC has r1 out and gets {what} from r2: it asks no other, the peer gets every duty"
                    (fun () ->
                        task {
                            for seed in 1..20 do
                                let key, rs = runners (8300 + seed) 3 4
                                let rnd = Random seed
                                let ms = [| for _ in 0..9 -> rnd.Next(0, 6) |]

                                let a =
                                    vc
                                        key
                                        3
                                        rs
                                        { plain with
                                            Out = fun i -> i = 1UL
                                            Link =
                                                fun i ->
                                                    if i = 1UL then silent
                                                    elif i = 2UL then answers r2
                                                    else after (Task.Delay ms[int i])
                                        }

                                let b =
                                    vc
                                        key
                                        3
                                        rs
                                        { plain with
                                            Link = fun i -> after (Task.Delay ms[int i + 4])
                                        }

                                let ra, rb = far key (vote 1), far key (vote 2)
                                let ta, tb = signDeadline a ra, signDeadline b rb
                                let! oa = ta
                                let! ob = tb
                                Expect.isTrue (verifies key rb ob) $"seed {seed}: the peer completes: {ob.Describe}"
                                Expect.equal (List.ofSeq a.Asked) [ 2UL ] $"seed {seed}: r2 only"

                                Expect.isTrue
                                    (match r2, oa with
                                     | Refused _, Refused(PolicyDenied _)
                                     | Failed _, Failed(Transport _) -> true
                                     | _ -> false)
                                    $"seed {seed}: the cause: {oa.Describe}"
                        })

            testT "a member that is out does not count, a slow one still does" (fun () ->
                task {
                    let key, rs = runners 8401 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 100.0)
                                Out = fun i -> i = 1UL
                                Link =
                                    fun i ->
                                        if i = 1UL then silent
                                        elif i = 2UL then after (Task.Delay 600)
                                        else direct
                            }

                    let req = far key (vote 1)
                    let! o = signDeadline v req
                    Expect.isTrue (verifies key req o) $"r3, r4 and the slow r2: {o.Describe}"
                })

            testT "3 of 4 split two and two: a loss of its own kind, with its own miss reason" (fun () ->
                task {
                    let key, rs = runners 8501 3 4
                    // r3 and r4 signed for the peer, and r1 and r2 answer first.
                    let! _ = rs[2].Answer(far key (vote 2)) |> Task.FromResult
                    let! _ = rs[3].Answer(far key (vote 2)) |> Task.FromResult

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Link = fun i -> if i > 2UL then after (Task.Delay 200) else direct
                            }

                    let! o = signDeadline v (far key (vote 1))

                    Expect.isTrue
                        (match o with
                         | Refused(SplitWithPeer _) -> true
                         | _ -> false)
                        o.Describe

                    Expect.equal (Metrics.missReason o) "split_with_peer" "the alerts include it"
                })

            testT "one signature held and the rest lost is no split: the peer may have m" (fun () ->
                task {
                    let key, rs = runners 8502 3 4

                    for r in List.tail rs do
                        r.Answer(far key (vote 2)) |> ignore

                    let v = vc key 3 rs plain
                    let! o = signDeadline v (far key (vote 1))
                    Expect.isTrue (isLost o) o.Describe
                    Expect.equal (Metrics.missReason o) "lost_to_peer" "no alert"
                })

            testT "a loser with a late signature is no split" (fun () ->
                task {
                    let key, rs = runners 8503 3 4
                    let late, second = TaskCompletionSource(), TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 300.0)
                                OnLine = ignore
                                Link =
                                    fun i ->
                                        fun _ _ ->
                                            task {
                                                if i = 1UL then
                                                    do! late.Task
                                                    return ValueNone
                                                else
                                                    do! second.Task
                                                    return ValueSome lostText
                                            }
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r2 decides" (fun () -> v.Asked.Count = 2)
                    late.SetResult()
                    do! Task.Delay 30
                    second.SetResult()
                    let! o = t
                    Expect.equal (Metrics.missReason o) "lost_to_peer" o.Describe
                })

            testT "pipeline: a split keeps the key and is logged as a warning" (fun () ->
                task {
                    let key = pk (secretOf 851)

                    let backend =
                        { (vc key 1 [ Runner(1UL, secretOf 851) ] plain).Group with
                            Sign = fun _ _ -> Task.FromResult(Refused(SplitWithPeer "r3"))
                        }

                    let registry = KeyRegistry()
                    registry.Add(key, backend) |> ignore
                    registry.SetState(key, KeyState.Active)

                    let db =
                        match
                            Slashing.SlashingDb.Open(
                                new Slashing.FileMarkFile(IO.Path.Combine(tempDir (), "s.db")),
                                root 1
                            )
                        with
                        | Ok db -> db
                        | Error e -> failwith e

                    use _ = db
                    db.RegisterKeys [ key, Slashing.KeyOrigin.StartedEmpty ] |> ignore
                    let log, lines = Log.memory ()
                    let pipeline = Pipeline(db, registry, TimeProvider.System, log)
                    let! _ = pipeline.SignBurst([| far key (vote 1) |], CancellationToken.None)
                    Expect.equal (registry.TryGet key).Value.State KeyState.Active "the key keeps signing"

                    Expect.isTrue
                        (lines |> Seq.exists (fun l -> l.StartsWith "WARN" && l.Contains "lost for both VCs"))
                        "a warning"
                })

            testT "turns passed on are counted by signer and reason" (fun () ->
                task {
                    use collector = new Eplix.Metrics.Prometheus.Collector([ Metrics.MeterName ])
                    let key, rs = runners 8601 3 6

                    // Names of their own, since other tests count turns too.
                    let count (i: int) (reason: string) =
                        Eplix.Tests.MetricsTests.seriesValue
                            (collector.Render [])
                            $"""eplix_ha_turns_passed_total{{reason="{reason}",signer="turns r{i}"}}"""
                        |> Option.defaultValue 0.0

                    let v =
                        vcNamed
                            "turns"
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 100.0)
                                Out = fun i -> i = 1UL
                                Link =
                                    fun i ->
                                        match i with
                                        | 1UL
                                        | 2UL -> silent
                                        | 3UL -> answers (Refused(PolicyDenied "forbidden"))
                                        | _ -> direct
                            }

                    let req = far key (vote 1)
                    let! o = signDeadline v req
                    Expect.isTrue (verifies key req o) o.Describe
                    Expect.equal (count 1 "out") 1.0 "r1 out"
                    Expect.equal (count 2 "slow") 1.0 "r2 slow"
                    Expect.equal (count 3 "policy") 1.0 "r3 refused"
                    Expect.equal (List.sum [ for r in [ "out"; "slow"; "policy" ] -> count 4 r ]) 0.0 "r4 decided"
                })

            test "turnWait: the configured wait, at most half of the time left, never zero" {
                let ms (x: float) = TimeSpan.FromMilliseconds x
                Expect.equal (Threshold.turnWait (ms 500.0) (ms 2000.0)) (ms 500.0) "the wait"
                Expect.equal (Threshold.turnWait (ms 3000.0) (ms 2000.0)) (ms 1000.0) "half"
                Expect.equal (Threshold.turnWait (ms 500.0) (ms 600.0)) (ms 300.0) "half of a short rest"
                Expect.equal (Threshold.turnWait (ms 500.0) TimeSpan.Zero) (ms 1.0) "never zero"
            }

            testT "a wait past half of the member's budget ends at half of it" (fun () ->
                task {
                    let key, rs = runners 8701 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Budget = TimeSpan.FromSeconds 3.0
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let sw = Diagnostics.Stopwatch.StartNew()
                    let! _ = signDeadline v (far key (vote 1))
                    Expect.isGreaterThan sw.Elapsed (TimeSpan.FromSeconds 1.4) "not sooner than half"
                    Expect.isLessThan sw.Elapsed (TimeSpan.FromSeconds 2.8) "not the 20 s wait or the whole budget"
                })

            testT "an earlier member's late loss does not end the duty while the next one decides" (fun () ->
                task {
                    let key, rs = runners 8702 3 4
                    let late, second = TaskCompletionSource(), TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 300.0)
                                Link =
                                    fun i _ _ ->
                                        task {
                                            if i = 1UL then
                                                do! late.Task
                                                return ValueSome lostText
                                            elif i = 2UL then
                                                do! second.Task
                                                return ValueNone
                                            else
                                                return ValueNone
                                        }
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! eventually "r2 decides" (fun () -> v.Asked.Count = 2)
                    late.SetResult()
                    do! Task.Delay 30
                    second.SetResult()
                    let! o = t
                    Expect.isTrue (verifies key req o) $"r2, r3 and r4 sign: {o.Describe}"
                })

            testT "an earlier member's late slashable refusal stops the group while the next one decides" (fun () ->
                task {
                    let key, rs = runners 8703 3 4
                    let late = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromSeconds 2.0)
                                Link =
                                    fun i req ct ->
                                        task {
                                            if i = 1UL then
                                                do! late.Task
                                                return ValueSome(Refused(Slashable "SURROUND"))
                                            else
                                                return! silent req ct
                                        }
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r2 decides" (fun () -> v.Asked.Count = 2)
                    late.SetResult()
                    let! o = t
                    Expect.isTrue (isSlashable o) o.Describe
                    Expect.equal v.Asked.Count 2 "no other member"
                })

            testT "m late signatures complete the duty: the members not asked yet get the message too" (fun () ->
                task {
                    let key, rs = runners 8704 3 5
                    let late = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 400.0)
                                Link =
                                    fun i ->
                                        if i < 4UL then after late.Task
                                        elif i = 4UL then silent
                                        else direct
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! eventually "r4 decides" (fun () -> v.Asked.Count = 4)
                    late.SetResult()
                    let! o = t
                    Expect.isTrue (verifies key req o) o.Describe
                    do! eventually "r5 keeps the mark too" (fun () -> v.Asked.Count = 5)
                })

            testT "m late signatures of a key halted meanwhile: the last member is not asked" (fun () ->
                task {
                    let key, rs = runners 8706 3 5
                    let late = TaskCompletionSource()
                    let mutable may = true

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 400.0)
                                MaySign = fun () -> Volatile.Read &may
                                Link =
                                    fun i ->
                                        if i < 4UL then after late.Task
                                        elif i = 4UL then silent
                                        else direct
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r4 decides" (fun () -> v.Asked.Count = 4)
                    Volatile.Write(&may, false)
                    late.SetResult()
                    let! _ = t
                    do! Task.Delay 30
                    Expect.equal v.Asked.Count 4 "r5 is not asked"
                })

            testT "members that go out during a slow turn: no other member is asked" (fun () ->
                task {
                    let key, rs = runners 8707 3 4
                    let mutable out = false

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 200.0)
                                Budget = TimeSpan.FromSeconds 5.0
                                Out = fun i -> i > 2UL && Volatile.Read &out
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r1 is asked" (fun () -> v.Asked.Count = 1)
                    Volatile.Write(&out, true)
                    let! o = t
                    Expect.isFalse o.IsSigned o.Describe
                    Expect.equal (List.ofSeq v.Asked) [ 1UL ] "r2 stays free for the peer"
                })

            testT "the caller's cancel ends the wait for m members" (fun () ->
                task {
                    let key, rs = runners 8705 3 4
                    let v = vc key 3 rs { plain with Out = fun i -> i > 1UL }
                    use cts = new CancellationTokenSource(100)
                    let! o = (v.Group.Sign (far key (vote 1)) cts.Token).WaitAsync(TimeSpan.FromSeconds 10.0)
                    Expect.equal o (Failed SignFailure.Timeout) "timed out"
                    Expect.isEmpty v.Asked "no member"
                })

            testT "tee module: ha_first_wait_ms is the wait" (fun () ->
                task {
                    let change (s: TeeModule.Settings) =
                        { s with
                            HaPeer = true
                            HaFirstWait = TimeSpan.FromMilliseconds 100.0
                            Timeout = TimeSpan.FromSeconds 60.0
                        }

                    let set, rs, keys, _ = Eplix.Tests.TeeTests.teeSetWith change Log.none
                    let! found, _ = set.Discover CancellationToken.None

                    for x in set.Endpoints do
                        do! x.PollHealth CancellationToken.None

                    let key = pk (fst keys.Head)
                    let req = far key (vote 1)

                    for r in rs do
                        r.Expect req

                    rs[0].DropConnections()
                    let group = (Map.ofList found)[key]
                    let! o = (group.Sign req CancellationToken.None).WaitAsync(TimeSpan.FromSeconds 10.0)
                    Expect.isTrue o.IsSigned $"r2 and r3 after 100 ms: {o.Describe}"
                })

            testT "tee module: a runner cannot sign by its HEALTH state or without a connection" (fun () ->
                task {
                    let set, rs, _, _ = Eplix.Tests.TeeTests.teeSetWith id Log.none
                    let x = set.Endpoints.Head
                    Expect.equal x.State RunnerSignState.Pending "no HEALTH answer yet"
                    Expect.isFalse x.CannotSign "pending: its first request waits for HEALTH"

                    let state (json: string) =
                        task {
                            rs[0].SetHealth json
                            do! x.PollHealth CancellationToken.None
                            return x.CannotSign
                        }

                    let! ready = state """{"protocol":2,"ready":true}"""
                    Expect.isFalse ready "ready"
                    let! refusing = state """{"protocol":2,"ready":false}"""
                    Expect.isTrue refusing "refusing"
                    let! gone = state """{"protocol":2,"ready":true,"mark_log_lost":"mark file missing"}"""
                    Expect.isTrue gone "gone"
                    let! again = state """{"protocol":2,"ready":true}"""
                    Expect.isFalse again "ready again"
                    rs[0].ConnectionsUp <- 0
                    Expect.isTrue x.CannotSign "no connection up"
                })

            testT "tee module: a running VC's set asks the registry before each send" (fun () ->
                task {
                    let registry = KeyRegistry()

                    let set, rs, keys, _ =
                        Eplix.Tests.TeeTests.teeSetOn
                            (TeeModule.setFor registry)
                            (fun s -> { s with HaPeer = true })
                            Log.none

                    let! found, _ = set.Discover CancellationToken.None

                    for x in set.Endpoints do
                        do! x.PollHealth CancellationToken.None

                    let key = pk (fst keys.Head)
                    let group = (Map.ofList found)[key]
                    registry.Add(key, group) |> ignore
                    registry.SetState(key, KeyState.Halted "test")
                    let! o = group.Sign (far key (vote 1)) CancellationToken.None
                    Expect.equal o (Refused(PolicyDenied "key is not active")) "halted"
                    Expect.equal [ for r in rs -> r.SignCalls ] [ 0; 0; 0 ] "no runner is asked"
                })

            test "tee module: the start line gives the group, the share indices and the wait in use" {
                let mutable got: TeeModule.Settings voption = ValueNone

                Eplix.Tests.TeeTests.teeSetWith
                    (fun s ->
                        got <-
                            ValueSome
                                { s with
                                    HaFirstWait = TimeSpan.FromSeconds 3.0
                                    Timeout = TimeSpan.FromSeconds 2.0
                                }

                        s)
                    Log.none
                |> ignore

                let line =
                    TeeModule.haOrderLine
                        got.Value
                        {
                            Threshold = 3
                            Members = [ "d", 4UL; "a", 2UL; "b", 1UL; "c", 3UL ]
                        }

                Expect.stringContains line "3 of 4" "the group"
                Expect.stringContains line "b (share 1), a (share 2), c (share 3), d (share 4)" "by share index"
                Expect.stringContains line "1000 ms" "half of timeout_ms, not the 3000 ms configured"
            }

            for name, duty in [ "attestation", vote; "block", blockOf; "PTC vote", ptc ] do
                testT $"a {name} lost to the peer is no warning; a refusal and a failure are" (fun () ->
                    task {
                        for answer, warns in
                            [
                                lostText, false
                                Refused(PolicyDenied "forbidden"), true
                                Failed(Transport "refused"), true
                            ] do
                            let key, rs = runners 8801 3 4

                            let v =
                                vc
                                    key
                                    3
                                    rs
                                    { plain with
                                        Link = fun i -> if i = 1UL then answers answer else direct
                                    }

                            let! _ = signDeadline v (far key (duty 1))
                            do! Task.Delay 30
                            let text = String.Join('\n', v.Lines)
                            Expect.equal (v.Lines |> Seq.exists (fun l -> l.StartsWith "WARN")) warns text

                            if not warns then
                                Expect.stringContains text "lost to an HA peer" "still in the debug log"
                    })

            testT "a duty that ends with no answer at all is a warning with a reason" (fun () ->
                task {
                    let key, rs = runners 8803 3 4
                    let asked = ref false

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 100.0)
                                Out = fun i -> asked.Value && i > 1UL
                                Link =
                                    fun _ req ct ->
                                        asked.Value <- true
                                        silent req ct
                            }

                    let! o = signDeadline v (far key (vote 1))
                    let text = String.Join('\n', v.Lines)
                    Expect.equal (List.ofSeq v.Asked) [ 1UL ] "only the first runner was asked"

                    Expect.isTrue
                        (v.Lines |> Seq.exists (fun l -> l.StartsWith "WARN" && l.Contains "not enough signatures"))
                        text

                    match o with
                    | Failed(Unavailable why) -> Expect.stringContains why "3 needed" "the reason"
                    | o -> failtest $"{o}"
                })

            testT "late losses of slow members end the duty without a warning about them" (fun () ->
                task {
                    let key, rs = runners 8802 2 3
                    let late = TaskCompletionSource()

                    let v =
                        vc
                            key
                            2
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 100.0)
                                Link =
                                    fun i _ _ ->
                                        task {
                                            if i < 3UL then
                                                do! late.Task
                                                return ValueSome lostText
                                            else
                                                do! Task.Delay 5000
                                                return ValueNone
                                        }
                            }

                    let t = signDeadline v (far key (vote 1))
                    do! eventually "r3 decides" (fun () -> v.Asked.Count = 3)
                    late.SetResult()
                    let! o = t
                    Expect.isTrue (isLost o) o.Describe

                    Expect.isFalse
                        (v.Lines |> Seq.exists (fun l -> l.StartsWith "WARN" && not (l.Contains "gave no answer")))
                        (String.Join('\n', v.Lines))
                })

            testT "tee module: the wait for a free connection is not part of the runner's time" (fun () ->
                task {
                    let change (s: TeeModule.Settings) =
                        { s with
                            HaPeer = true
                            HaFirstWait = TimeSpan.FromMilliseconds 1000.0
                            Timeout = TimeSpan.FromSeconds 60.0
                        }

                    let set, rs, keys, _ = Eplix.Tests.TeeTests.teeSetWith change Log.none
                    let! found, _ = set.Discover CancellationToken.None

                    for x in set.Endpoints do
                        do! x.PollHealth CancellationToken.None

                    let key = pk (fst keys.Head)
                    let req = far key (vote 1)

                    for r in rs do
                        r.Expect req

                    // 700 ms for a connection and 700 ms for the answer.
                    rs[0].DropConnections()
                    rs[0].AnswerAfter <- TimeSpan.FromMilliseconds 700.0
                    let group = (Map.ofList found)[key]
                    let t = group.Sign req CancellationToken.None
                    do! Task.Delay 700
                    rs[0].FreeConnection()
                    do! Task.Delay 500
                    Expect.equal [ for r in rs -> r.SignCalls ] [ 1; 0; 0 ] "r1 still decides"
                    let! o = t.WaitAsync(TimeSpan.FromSeconds 10.0)
                    Expect.isTrue o.IsSigned o.Describe
                    Expect.equal rs[0].SignClasses [ PoolClass.First ] "before the pool's other requests"
                    let sync = far key (Duty.RandaoReveal 1UL)

                    for r in rs do
                        r.Expect sync

                    let! _ = group.Sign sync CancellationToken.None
                    Expect.equal rs[0].SignClasses.Tail [ PoolClass.High ] "a duty without turns is not"
                })

            testT "one VC's queue to the first runner is long: both VCs still start at that runner" (fun () ->
                task {
                    // B needs 1,400 ms in all, more than the wait, and the runner itself 700 ms.
                    let key, rs = runners 8901 3 4

                    let slow =
                        { plain with
                            Wait = ValueSome(TimeSpan.FromMilliseconds 1000.0)
                            Queue = fun i -> if i = 1UL then Task.Delay 700 else Task.CompletedTask
                            Link = fun i -> if i = 1UL then after (Task.Delay 700) else direct
                        }

                    let a, b = vc key 3 rs plain, vc key 3 rs slow
                    let ra, rb = far key (vote 1), far key (vote 2)
                    let tb = signDeadline b rb
                    let! oa = signDeadline a ra
                    let! ob = tb
                    safe key [ ra; rb ] [ oa; ob ]
                    Expect.isTrue (verifies key ra oa) $"A completes: {oa.Describe}"
                    Expect.isTrue (isLost ob) $"B lost it: {ob.Describe}"
                    Expect.equal (List.ofSeq b.Asked) [ 1UL ] "B asked r1 only"
                })

            testT
                "a request that never gets a connection passes the turn on after the wait, and counts as busy"
                (fun () ->
                    task {
                        use collector = new Eplix.Metrics.Prometheus.Collector([ Metrics.MeterName ])
                        let key, rs = runners 8902 3 4

                        let count (i: int) (reason: string) =
                            Eplix.Tests.MetricsTests.seriesValue
                                (collector.Render [])
                                $"""eplix_ha_turns_passed_total{{reason="{reason}",signer="queue r{i}"}}"""
                            |> Option.defaultValue 0.0

                        let v =
                            vcNamed
                                "queue"
                                key
                                3
                                rs
                                { plain with
                                    Wait = ValueSome(TimeSpan.FromMilliseconds 300.0)
                                    Queue = fun i -> if i = 1UL then Task.Delay 60_000 else Task.CompletedTask
                                }

                        let req = far key (vote 1)
                        let sw = Diagnostics.Stopwatch.StartNew()
                        let! o = signDeadline v req
                        Expect.isTrue (verifies key req o) o.Describe
                        Expect.isGreaterThan sw.Elapsed (TimeSpan.FromMilliseconds 290.0) "not before the wait"
                        Expect.isLessThan sw.Elapsed (TimeSpan.FromSeconds 5.0) "the member's 60 s do not count"
                        Expect.equal (List.ofSeq v.Asked |> List.sort) [ 2UL; 3UL; 4UL ] "r1 did not get it yet"
                        Expect.equal (count 1 "busy") 1.0 "busy"
                        Expect.equal (count 1 "slow") 0.0 "not slow"

                        Expect.isTrue
                            (v.Lines
                             |> Seq.exists (fun l ->
                                 l.StartsWith "WARN" && l.Contains "did not go out to member queue r1"))
                            (String.Join('\n', v.Lines))
                    })

            testT "a silent runner passes the turn on after the wait from the send" (fun () ->
                task {
                    let key, rs = runners 8903 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 1000.0)
                                Queue = fun i -> if i = 1UL then Task.Delay 500 else Task.CompletedTask
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let req = far key (vote 1)
                    let sw = Diagnostics.Stopwatch.StartNew()
                    let! o = signDeadline v req
                    Expect.isTrue (verifies key req o) o.Describe
                    Expect.isGreaterThan sw.Elapsed (TimeSpan.FromMilliseconds 1400.0) "500 ms and the wait"
                    Expect.isLessThan sw.Elapsed (TimeSpan.FromMilliseconds 1950.0) "less than twice the wait"
                    Expect.isTrue (v.Lines |> Seq.exists (fun l -> l.Contains "r1 gave no answer")) "slow, not busy"
                })

            testT "both limits of a turn leave the next member a quarter of the time at least" (fun () ->
                task {
                    // Budget 4 s: 2 s to go out, used up to 1.8 s, then half of the 2.2 s left.
                    let key, rs = runners 8904 3 4

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Budget = TimeSpan.FromSeconds 4.0
                                Queue = fun i -> if i = 1UL then Task.Delay 1800 else Task.CompletedTask
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let req = far key (vote 1)
                    let sw = Diagnostics.Stopwatch.StartNew()
                    let! o = signDeadline v req
                    Expect.isTrue (verifies key req o) o.Describe
                    Expect.isGreaterThan sw.Elapsed (TimeSpan.FromSeconds 2.8) "1.8 s and 1.1 s"
                    Expect.isLessThan sw.Elapsed (TimeSpan.FromSeconds 3.4) "not 1.8 s and 2 s"
                })

            testT "a request that goes out after its turn does not lengthen the next member's turn" (fun () ->
                task {
                    let key, rs = runners 8905 3 4
                    let free = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 600.0)
                                Queue =
                                    fun i ->
                                        if i = 1UL then free.Task
                                        elif i = 2UL then Task.Delay 60_000
                                        else Task.CompletedTask
                                Link = fun i -> if i = 1UL then silent else direct
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! eventually "r2's turn" (fun () -> v.Lines |> Seq.exists (fun l -> l.Contains "member tee r1"))
                    free.SetResult()
                    // r2's request never goes out, so r3 decides and too few members are left.
                    do! eventually "r3's turn" (fun () -> v.Lines |> Seq.exists (fun l -> l.Contains "member tee r2"))

                    for i in 1..2 do
                        Expect.isTrue
                            (v.Lines |> Seq.exists (fun l -> l.Contains $"did not go out to member tee r{i} in 600 ms"))
                            (String.Join('\n', v.Lines))

                    do! eventually "r1, r3 and r4 have it" (fun () -> v.Asked.Count = 3)
                    ignore t
                })

            testT "a late answer counts also when its request went out after the turn" (fun () ->
                task {
                    let key, rs = runners 8906 3 4
                    let free = TaskCompletionSource()

                    let v =
                        vc
                            key
                            3
                            rs
                            { plain with
                                Wait = ValueSome(TimeSpan.FromMilliseconds 200.0)
                                Queue = fun i -> if i = 1UL then free.Task else Task.CompletedTask
                                Link = fun i -> if i = 4UL then answers (Failed(Transport "down")) else direct
                            }

                    let req = far key (vote 1)
                    let t = signDeadline v req
                    do! eventually "r2, r3 and r4 have it" (fun () -> v.Asked.Count = 3)
                    do! Task.Delay 30
                    Expect.isFalse t.IsCompleted "two signatures"
                    free.SetResult()
                    let! o = t
                    Expect.isTrue (verifies key req o) $"r1's makes three: {o.Describe}"
                })
        ]
