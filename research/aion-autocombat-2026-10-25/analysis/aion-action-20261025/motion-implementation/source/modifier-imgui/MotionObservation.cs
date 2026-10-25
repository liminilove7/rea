using System.Diagnostics;
using AttackSpeedLab;

namespace AionLab;

/// <summary>Wall-clock bounds plus host monotonic ticks; neither is a game-input timestamp.</summary>
internal record ReadWindow(DateTimeOffset StartedUtc, DateTimeOffset EndedUtc,
    long StartedTicks, long EndedTicks, long Frequency)
{
    public double DurationMilliseconds => (EndedTicks - StartedTicks) * 1000.0 / Frequency;
    internal static (DateTimeOffset Utc, long Ticks) Begin() => (DateTimeOffset.UtcNow, Stopwatch.GetTimestamp());
    internal static ReadWindow End((DateTimeOffset Utc, long Ticks) start) =>
        new(start.Utc, DateTimeOffset.UtcNow, start.Ticks, Stopwatch.GetTimestamp(), Stopwatch.Frequency);
}

// Properties deliberately replace Vector3 public fields at the JSON boundary.
internal record PositionCoordinates(float X, float Y, float Z);
internal record PositionRead(string Address, string RawHex, PositionCoordinates Coordinates, ReadWindow Window, string Error);
internal record LocalObjectIdentity(ushort Handle, string Entity, string Character, uint Identifier);
internal record LocalBindingRead(LocalObjectIdentity Value, ReadWindow Window, string Error);

/// <summary>Two sequential coordinate observations surrounding action reads, not an atomic game snapshot.</summary>
internal record ClientMotionObservation(LocalBindingRead BeforeBinding, PositionRead BeforeAction,
    PositionRead AfterAction, LocalBindingRead AfterBinding, bool LayoutVerified, string[] Issues,
    ReadWindow Window, string Source)
{
    public bool BindingMatched => BeforeBinding.Error == null && AfterBinding.Error == null &&
        BeforeBinding.Value != null && BeforeBinding.Value == AfterBinding.Value;
    // Different coordinate values are valid movement observations, not unstable scalar reads.
    public bool CoordinatesAvailable => BindingMatched && LayoutVerified &&
        BeforeAction?.Coordinates != null && AfterAction?.Coordinates != null;
}

internal static class MotionObservationReader
{
    private static LocalBindingRead Binding(IMemory memory, ulong b, Role role)
    {
        var start = ReadWindow.Begin(); LocalObjectIdentity value = null; string error = null;
        try
        {
            ushort handle = Mem.U16(memory, b + Profile.LocalHandle);
            byte[] node = memory.Read(role.Node, 48);
            if (handle != role.Handle || BitConverter.ToUInt16(node, 32) != handle ||
                BitConverter.ToUInt64(node, 40) != role.Entity || Mem.U64(memory, role.Entity + 0x380) != role.Character ||
                Mem.U64(memory, role.Character + 8) != role.Entity || Mem.U64(memory, role.Character) != b + 0xD53940)
                throw new InvalidDataException("本地角色实体/组件/树节点绑定改变。");
            value = new(handle, Mem.Hex(role.Entity), Mem.Hex(role.Character), Mem.Value(memory, role.Character + 0x2C, 4));
        }
        catch (Exception e) when (LifeReader.Expected(e)) { error = e.Message; }
        return new(value, ReadWindow.End(start), error);
    }

    private static PositionRead Position(IMemory memory, ulong entity, bool verified)
    {
        var start = ReadWindow.Begin(); string raw = null, error = null; PositionCoordinates coordinates = null;
        try
        {
            if (!verified) throw new InvalidDataException("坐标布局未验证，未读取坐标地址。");
            byte[] bytes = memory.Read(entity + 0x5EC, 12); raw = Convert.ToHexString(bytes);
            var p = EntityReader.DecodePosition(bytes); coordinates = new(p.X, p.Y, p.Z);
        }
        catch (Exception e) when (LifeReader.Expected(e)) { error = e.Message; }
        return new(Mem.Hex(entity + 0x5EC), raw, coordinates, ReadWindow.End(start), error);
    }

    internal static ClientMotionObservation Read(IMemory memory, ulong b, ulong engine, Role role,
        out ClientActionObservation action)
    {
        var start = ReadWindow.Begin(); var issues = new List<string>();
        var beforeBinding = Binding(memory, b, role); bool verified = false;
        try
        {
            const string getterBytes = "84D27513F7818001000008040000488D812C0600007507488D81EC050000C3CC";
            ulong vt = Mem.U64(memory, role.Entity);
            if (Mem.U64(memory, vt + 8) != engine + 0x78D0 || Mem.U64(memory, vt + 0xC0) != engine + 0x19190 ||
                Convert.ToHexString(memory.Read(engine + 0x78D0, getterBytes.Length / 2)) != getterBytes)
                throw new InvalidDataException("实体坐标入口与已有REA字节证据不匹配。");
            verified = true;
        }
        catch (Exception e) when (LifeReader.Expected(e)) { issues.Add(e.Message); }
        var before = Position(memory, role.Entity, verified);
        action = ActionObservationReader.Read(memory, b, role.Character);
        var after = Position(memory, role.Entity, verified);
        var afterBinding = Binding(memory, b, role);
        foreach (var error in new[] { beforeBinding.Error, before.Error, after.Error, afterBinding.Error })
            if (error != null) issues.Add(error);
        if (beforeBinding.Value != afterBinding.Value) issues.Add("本地对象标识在本轮读取期间改变。");
        return new(beforeBinding, before, after, afterBinding, verified, issues.ToArray(), ReadWindow.End(start),
            "REA既有CryEntitySystem 78D0 / 实体+5EC坐标候选；辅助只读：绑定→坐标→动作两读→坐标→绑定。坐标变化不等于错误；不是输入跟踪、原子快照或服务器位移证明。");
    }
}
