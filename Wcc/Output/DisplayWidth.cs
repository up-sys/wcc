using System.Globalization;
using System.Text;

namespace Wcc.Output;

/// <summary>
/// Measures how many console columns a string occupies. East Asian wide
/// and fullwidth characters and emoji take two columns, combining marks
/// take none, and everything else takes one.
/// </summary>
internal static class DisplayWidth
{
    internal static int Of(string value)
    {
        var width = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (IsZeroWidth(rune)) continue;
            width += IsWide(rune) ? 2 : 1;
        }

        return width;
    }

    private static bool IsZeroWidth(Rune rune) => rune.Value <= 0xFFFF &&
        CharUnicodeInfo.GetUnicodeCategory((char)rune.Value)
            is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark;

    private static bool IsWide(Rune rune)
    {
        var value = rune.Value;
        return value is
            // Hangul Jamo initial consonants and CJK radicals through Kana supplement.
            >= 0x1100 and <= 0x115F or
            >= 0x2E80 and <= 0x303E or
            >= 0x3041 and <= 0x33FF or
            // CJK unified ideographs and extensions, Yi, Hangul syllables.
            >= 0x3400 and <= 0x4DBF or
            >= 0x4E00 and <= 0x9FFF or
            >= 0xA000 and <= 0xA4CF or
            >= 0xA960 and <= 0xA97F or
            >= 0xAC00 and <= 0xD7A3 or
            // CJK compatibility ideographs and vertical forms.
            >= 0xF900 and <= 0xFAFF or
            >= 0xFE10 and <= 0xFE19 or
            // Fullwidth and halfwidth forms.
            >= 0xFF00 and <= 0xFF60 or
            >= 0xFFE0 and <= 0xFFE6 or
            // Emoji and CJK extension blocks beyond the basic multilingual plane.
            >= 0x1F300 and <= 0x1F64F or
            >= 0x1F680 and <= 0x1F6FF or
            >= 0x1F900 and <= 0x1F9FF or
            >= 0x20000 and <= 0x3FFFD;
    }
}