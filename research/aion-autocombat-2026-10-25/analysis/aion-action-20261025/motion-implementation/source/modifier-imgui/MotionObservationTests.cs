using System.Text.Json;
using AttackSpeedLab;

namespace AionLab;

internal static class MotionObservationTests
{
    private sealed class Fixture : IMemory
    {
        private readonly EntityReaderTests.Fixture inner = new();
        internal bool Moving, InvalidPosition, MissingPosition, RecycleLocal, FailAction, WrongLayout;
        private int positions, identifiers;
        internal Role Role => inner.Role;
        public byte[] Read(ulong address, int count)
        {
            const ulong b = EntityReaderTests.Fixture.B, c = EntityReaderTests.Fixture.Player;
            if (address == EntityReaderTests.Fixture.Engine + 0x78D0 && WrongLayout) return new byte[count];
            if (address == c + 0x2C)
                return BitConverter.GetBytes(RecycleLocal && ++identifiers > 1 ? 101u : 100u);
            if (address == EntityReaderTests.Fixture.PlayerEntity + 0x5EC)
            {
                if (MissingPosition) throw new IOException("Synthetic unavailable local coordinates");
                float x = InvalidPosition ? float.NaN : Moving && ++positions > 1 ? 2 : 1;
                return BitConverter.GetBytes(x).Concat(BitConverter.GetBytes(2f)).Concat(BitConverter.GetBytes(3f)).ToArray();
            }
            ulong[] actions = [0x1690, 0x1694, 0x16A0, 0x16A4, 0x16A8, 0x16AC, 0x1E90, 0x1ED8, 0x1104];
            if (actions.Any(offset => address == c + offset) || address == b + 0x146F388)
            {
                if (FailAction && address == c + 0x1690) throw new IOException("Synthetic unavailable goal");
                return BitConverter.GetBytes(address == c + 0x1694 ? 1u : 0u);
            }
            return inner.Read(address, count);
        }
        public void Write(ulong address, byte[] value) => throw new InvalidOperationException("Motion capture attempted write");
        public void Dispose() => inner.Dispose();
        internal Observation<TargetHealthSnapshot> Capture()
        {
            var s = TargetHealthReader.Read(this, 1, 2, EntityReaderTests.Fixture.B, EntityReaderTests.Fixture.Engine, Role)
                with { IdentityMatched = true };
            return new(s.Stable ? Availability.Ready : Availability.Stale, "Synthetic motion fixture; no game", s);
        }
    }

    internal static void Run(string path)
    {
        var checks = new List<string>();
        void Check(bool passed, string label) { if (!passed) throw new InvalidOperationException(label); checks.Add(label); }
        using var f = new Fixture { Moving = true }; var captured = f.Capture(); var s = captured.Value; var m = s.LocalMotion;
        Check(s.Stable && m.CoordinatesAvailable && s.LocalAction.GoalKind == 0 &&
            m.BeforeAction.Coordinates.X == 1 && m.AfterAction.Coordinates.X == 2,
            "Movement with GoalKind zero remains a valid coordinate observation; differing reads are preserved");
        Check(m.BeforeAction.Window.EndedTicks <= s.LocalAction.Window.StartedTicks &&
            s.LocalAction.Window.EndedTicks <= m.AfterAction.Window.StartedTicks &&
            m.Window.StartedTicks <= m.BeforeBinding.Window.StartedTicks && m.Window.EndedTicks >= m.AfterBinding.Window.EndedTicks,
            "Monotonic read bounds prove coordinate-action-coordinate order without claiming atomicity");
        using var document = JsonDocument.Parse(JsonSerializer.Serialize(captured));
        var json = document.RootElement.GetProperty("Value").GetProperty("LocalMotion");
        Check(json.GetProperty("BeforeAction").GetProperty("Coordinates").GetProperty("X").GetSingle() == 1 &&
            json.GetProperty("AfterAction").GetProperty("Coordinates").GetProperty("X").GetSingle() == 2 &&
            json.GetProperty("BeforeAction").GetProperty("RawHex").GetString().Length == 24,
            "Production JSON boundary retains XYZ properties and the two original twelve-byte readings");
        using var invalid = new Fixture { InvalidPosition = true }; var bad = invalid.Capture().Value;
        Check(!bad.LocalMotion.CoordinatesAvailable && bad.LocalMotion.BeforeAction.RawHex != null &&
            bad.LocalMotion.BeforeAction.Coordinates == null && bad.Life.RawIndicator == 100 && bad.LocalAction.Stable,
            "Nonfinite coordinates retain raw bytes and errors without erasing life or action facts");
        JsonSerializer.Serialize(bad);
        Check(true, "Nonfinite raw input serializes as explicit unknown coordinates rather than invalid JSON numbers");
        using var missing = new Fixture { MissingPosition = true }; var partial = missing.Capture();
        Check(partial.Value.Stable && partial.Value.LocalMotion.BindingMatched &&
            !partial.Value.LocalMotion.CoordinatesAvailable && partial.Value.LocalMotion.BeforeAction.Error != null &&
            !TargetStopLatch.Evaluate(partial, partial.Value.Binding, DateTimeOffset.UtcNow).StopRequired,
            "Missing position remains a separate unknown; existing health-stop semantics are not overwritten");
        using var recycle = new Fixture { RecycleLocal = true }; var reused = recycle.Capture();
        Check(!reused.Value.LocalMotion.BindingMatched && reused.Value.LocalMotion.BeforeBinding.Value.Identifier == 100 &&
            reused.Value.LocalMotion.AfterBinding.Value.Identifier == 101 &&
            TargetStopLatch.Evaluate(reused, reused.Value.Binding, DateTimeOffset.UtcNow).StopRequired,
            "Reused local addresses with a changed identifier preserve both bindings and stop observation");
        using var failed = new Fixture { FailAction = true }; var unavailable = failed.Capture().Value;
        Check(unavailable.LocalMotion.CoordinatesAvailable && !unavailable.LocalAction.Stable && unavailable.Life.Stable,
            "Action-field failure preserves independently collected coordinates and target life");
        using var wrong = new Fixture { WrongLayout = true }; var unsupported = wrong.Capture().Value.LocalMotion;
        Check(!unsupported.LayoutVerified && unsupported.BeforeAction.RawHex == null && unsupported.BindingMatched,
            "Unmatched position getter refuses coordinate decoding and keeps local identity facts");
        var latch = new TargetStopLatch(); latch.Start(captured, DateTimeOffset.UtcNow);
        var otherBinding = m.BeforeBinding.Value with { Identifier = 200 };
        var otherMotion = m with { BeforeBinding = m.BeforeBinding with { Value = otherBinding },
            AfterBinding = m.AfterBinding with { Value = otherBinding } };
        latch.Update(captured with { Value = s with { LocalMotion = otherMotion } }, DateTimeOffset.UtcNow);
        Check(latch.Assessment.StopRequired && latch.Assessment.Reasons.Any(r => r.Contains("本轮观察")),
            "Local object identifier is anchored across samples even when each individual sample is consistent");

        string directory = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path)), "motion-journal-" + Guid.NewGuid().ToString("N"));
        double time = 0;
        using (var controller = new HealthObservationController(_ => { }, _ => f.Capture(), () => time))
        {
            controller.Start(1, directory); time = .6; controller.Tick(); controller.Stop("Synthetic manual stop");
        }
        var journal = File.ReadAllLines(Directory.GetFiles(directory, "*.jsonl").Single()).Select(line => JsonDocument.Parse(line)).ToArray();
        try
        {
            Check(journal.Length == 3 && journal.All(j => j.RootElement.GetProperty("schemaVersion").GetInt32() == 2) &&
                journal[0].RootElement.GetProperty("captureSequence").GetInt64() < journal[1].RootElement.GetProperty("captureSequence").GetInt64() &&
                journal[1].RootElement.GetProperty("captureSequence").GetInt64() == journal[2].RootElement.GetProperty("captureSequence").GetInt64() &&
                journal[1].RootElement.GetProperty("observation").GetProperty("Value").GetProperty("LocalMotion").GetProperty("CoordinatesAvailable").GetBoolean(),
                "Actual journal start/sample/stop retains motion and marks the final duplicate capture with the same sequence");
        }
        finally { foreach (var entry in journal) entry.Dispose(); }
        using (new FileStream(Directory.GetFiles(directory, "*.jsonl").Single(), FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
        Check(true, "Read-only controller closes its completed motion journal");
        File.WriteAllText(path, JsonSerializer.Serialize(new { allPassed = true, checks,
            scope = "Production reader, JSON and bounded-controller fixtures; no game access, write, injected input or movement-function invocation." },
            new JsonSerializerOptions { WriteIndented = true }));
    }
}
