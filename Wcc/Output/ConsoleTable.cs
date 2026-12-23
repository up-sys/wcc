namespace Wcc.Output;

internal class Table
{
    private const int ColumnSpacing = 2;
    private readonly List<Row> rows = [];

    public void AddRow(Row row)
    {
        rows.Add(row);
    }

    public void Write()
    {
        var columnSizes = GetColumnSizes();

        foreach (var cells in rows.Select(row => row.Cells))
        {
            for (var i = 0; i < cells.Count; i++)
            {
                var cell = cells[i];
                cell.Write();
                if (i < cells.Count - 1)
                {
                    Console.Write(new string(' ', columnSizes[i] - cell.Length + ColumnSpacing));
                }
            }

            Console.WriteLine();
        }
    }

    private List<int> GetColumnSizes()
    {
        var sizes = new List<int>();

        foreach (var cells in rows.Select(row => row.Cells))
        {
            for (var i = 0; i < cells.Count; i++)
            {
                var length = cells[i].Length;

                if (i == sizes.Count)
                {
                    sizes.Add(length);
                    continue;
                }

                if (length > sizes[i])
                {
                    sizes[i] = length;
                }
            }
        }

        return sizes;
    }
}

internal class Row
{
    internal List<Text> Cells { get; } = [];

    public void AddCell(Text text)
    {
        Cells.Add(text);
    }

    public void AddEmpty()
    {
        AddCell(string.Empty);
    }
}

internal class Text
{
    private readonly List<TextFragment> fragments;
    public int Length { get; }

    private Text(List<TextFragment> fragments, int length)
    {
        this.fragments = fragments;
        Length = length;
    }

    public Text(string value, ConsoleColor? color) : this([new TextFragment(value, color)], DisplayWidth.Of(value))
    {
    }

    public static implicit operator Text(string value) => new(value, null);

    public static Text operator +(Text left, Text right)
    {
        return new Text([.. left.fragments, .. right.fragments], left.Length + right.Length);
    }

    internal void Write()
    {
        // Change the console color only when a run of same-colored fragments starts,
        // which keeps console API calls low for wide tables.
        ConsoleColor? current = null;
        foreach (var frag in fragments)
        {
            if (frag.Color != current)
            {
                if (current.HasValue) Console.ResetColor();
                if (frag.Color.HasValue) Console.ForegroundColor = frag.Color.Value;
                current = frag.Color;
            }

            Console.Write(frag.Value);
        }

        if (current.HasValue) Console.ResetColor();
    }
}

internal readonly record struct TextFragment(string Value, ConsoleColor? Color);
