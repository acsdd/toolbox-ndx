using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetDx.Core.Model;

/// <summary>
/// ISO 8601 duration formatting and parsing for <see cref="TimeSpan"/>.
/// Implemented here so the wire format does not depend on a framework API that
/// may or may not exist in a given target framework.
/// </summary>
public static class Duration
{
    /// <summary>Renders a duration as an ISO 8601 duration, for example <c>PT1M30.5S</c>.</summary>
    public static string ToIso8601(TimeSpan value)
    {
        // A negative duration is always a bug upstream. Render it as zero rather
        // than throwing: a diagnostic tool must never crash on its own output.
        if (value < TimeSpan.Zero)
        {
            value = TimeSpan.Zero;
        }

        var builder = new StringBuilder("P");
        if (value.Days > 0)
        {
            builder.Append(value.Days.ToString(CultureInfo.InvariantCulture)).Append('D');
        }

        builder.Append('T');

        if (value.Hours > 0)
        {
            builder.Append(value.Hours.ToString(CultureInfo.InvariantCulture)).Append('H');
        }

        if (value.Minutes > 0)
        {
            builder.Append(value.Minutes.ToString(CultureInfo.InvariantCulture)).Append('M');
        }

        var seconds = value.Seconds + (value.Milliseconds / 1000.0);
        builder.Append(seconds.ToString("0.###", CultureInfo.InvariantCulture)).Append('S');

        return builder.ToString();
    }

    /// <summary>Parses an ISO 8601 duration produced by <see cref="ToIso8601"/>.</summary>
    public static TimeSpan Parse(string iso8601)
    {
        if (string.IsNullOrWhiteSpace(iso8601))
        {
            return TimeSpan.Zero;
        }

        var text = iso8601.Trim();
        if (text.Length < 2 || text[0] != 'P')
        {
            throw new FormatException($"'{iso8601}' is not an ISO 8601 duration.");
        }

        var days = 0;
        var hours = 0;
        var minutes = 0;
        var seconds = 0d;
        var inTime = false;
        var index = 1;

        while (index < text.Length)
        {
            if (text[index] == 'T')
            {
                inTime = true;
                index++;
                continue;
            }

            var numberStart = index;
            while (index < text.Length && (char.IsAsciiDigit(text[index]) || text[index] == '.'))
            {
                index++;
            }

            if (numberStart == index || index >= text.Length)
            {
                throw new FormatException($"'{iso8601}' is not an ISO 8601 duration.");
            }

            var number = double.Parse(text[numberStart..index], CultureInfo.InvariantCulture);
            var unit = text[index++];

            switch (unit)
            {
                case 'D':
                    days = (int)number;
                    break;
                case 'H':
                    hours = (int)number;
                    break;
                case 'M':
                    if (!inTime)
                    {
                        throw new FormatException($"'{iso8601}' uses a months component, which Toolbox-NetDx never emits.");
                    }

                    minutes = (int)number;
                    break;
                case 'S':
                    seconds = number;
                    break;
                default:
                    throw new FormatException($"'{iso8601}' contains an unsupported unit '{unit}'.");
            }
        }

        return TimeSpan.FromDays(days)
               + TimeSpan.FromHours(hours)
               + TimeSpan.FromMinutes(minutes)
               + TimeSpan.FromSeconds(seconds);
    }
}

/// <summary>Serializes <see cref="TimeSpan"/> as an ISO 8601 duration.</summary>
public sealed class TimeSpanIsoConverter : JsonConverter<TimeSpan>
{
    public override TimeSpan Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return string.IsNullOrWhiteSpace(value) ? TimeSpan.Zero : Duration.Parse(value);
    }

    public override void Write(Utf8JsonWriter writer, TimeSpan value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(Duration.ToIso8601(value));
    }
}
