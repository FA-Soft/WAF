using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.UnitTests.Detection;

public class InputNormalizerTests
{
    [Theory]
    [InlineData("%3Cscript%3E", "<script>")]
    [InlineData("%253Cscript%253E", "<script>")]            // double encoded
    [InlineData("%25253C", "<")]                            // triple encoded
    [InlineData("%u003Cscript%u003E", "<script>")]          // IIS %u encoding
    [InlineData("%E2%82%AC", "€")]                          // UTF-8 bytes
    [InlineData("100%", "100%")]                            // malformed: kept
    [InlineData("%zz%4", "%zz%4")]
    [InlineData("&lt;script&gt;", "<script>")]
    [InlineData("&#x3C;&#60;", "<<")]
    [InlineData("%26lt%3B", "<")]                           // percent, then HTML
    [InlineData("＜ＳＣＲＩＰＴ＞", "<script>")]              // full-width (NFKC)
    [InlineData("UNION/**/SELECT", "union select")]
    [InlineData("UNION/*comment*/SELECT", "union select")]
    [InlineData("a/*unterminated", "a/*unterminated")] // not a comment: removing it would hide what follows (step 84)
    [InlineData("a \t\r\n  b", "a b")]
    [InlineData("..\\..\\win.ini", "../../win.ini")]
    [InlineData("a%00b", "a\0b")]                           // null byte kept
    [InlineData("MiXeD CaSe", "mixed case")]
    [InlineData("", "")]
    public void Values_are_decoded_and_canonicalized(string raw, string expected)
    {
        Assert.Equal(expected, InputNormalizer.Normalize(raw));
    }

    [Fact]
    public void Plus_is_a_space_only_where_requested()
    {
        Assert.Equal("union select", InputNormalizer.Normalize("UNION+SELECT", plusIsSpace: true));
        Assert.Equal("1+1", InputNormalizer.Normalize("1+1"));
        Assert.Equal("1+1", InputNormalizer.Normalize("1%2B1", plusIsSpace: true)); // encoded plus stays a plus
    }

    [Fact]
    public void Lone_surrogates_do_not_throw_and_become_replacement_characters()
    {
        var replacement = ((char)0xFFFD).ToString();

        // %uD800 decodes to a lone high surrogate, which Unicode normalization (NFKC) refuses.
        Assert.Equal(replacement, InputNormalizer.Normalize("%uD800"));
        Assert.Equal(replacement + "<script>", InputNormalizer.Normalize("%uDC00%3Cscript%3E"));
        Assert.Equal("a" + replacement + "b", InputNormalizer.Normalize("a" + (char)0xD800 + "b"));
    }

    [Fact]
    public void A_byte_swapped_byte_order_mark_does_not_throw()
    {
        // U+FFFE appears when UTF-16 is read in the wrong byte order; Unicode normalization refuses it.
        var replacement = ((char)0xFFFD).ToString();

        Assert.Equal("a" + replacement + "<", InputNormalizer.Normalize("a" + (char)0xFFFE + "%3C"));
    }

    [Fact]
    public void Percent_escapes_need_real_hex_digits()
    {
        // byte.TryParse alone accepts trailing null characters: "%d" + NUL must not become %0D.
        Assert.Equal("%d\0x", InputNormalizer.Normalize("%d\0x"));
        Assert.Equal("%u00\0\0", InputNormalizer.Normalize("%u00\0\0"));
        Assert.Equal("%+1", InputNormalizer.Normalize("%+1"));
    }

    [Fact]
    public void Comments_written_with_backslashes_are_removed_in_one_pass()
    {
        Assert.Equal("union select", InputNormalizer.Normalize(@"UNION\**\SELECT"));

        var once = InputNormalizer.Normalize(@"a\*b");
        Assert.Equal(once, InputNormalizer.Normalize(once));
    }

    [Fact]
    public void Valid_surrogate_pairs_are_kept()
    {
        var emoji = string.Concat((char)0xD83D, (char)0xDE00);

        Assert.Equal(emoji, InputNormalizer.Normalize("%uD83D%uDE00"));
        Assert.Equal(emoji + "é", InputNormalizer.Normalize("%F0%9F%98%80%C3%A9"));
    }

    [Fact]
    public void Decoding_stops_after_a_bounded_number_of_passes()
    {
        // Four levels of encoding: only three are undone.
        Assert.Equal("%3c", InputNormalizer.Normalize("%2525253C"));
    }
}
