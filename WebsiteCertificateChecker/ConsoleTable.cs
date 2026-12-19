namespace WebsiteCertificateChecker;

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

        foreach (var row in rows)
        {
            for (var i = 0; i < row.Cells.Count; i++)
            {
                var cell = row.Cells[i];
                cell.Write();
                if (i < row.Cells.Count - 1)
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

        foreach (var row in rows)
        {
            for (var i = 0; i < row.Cells.Count; i++)
            {
                var length = row.Cells[i].Length;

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

    private Text(int count, int length)
    {
        fragments = new List<TextFragment>(count);
        Length = length;
    }

    public Text(string value, ConsoleColor? color)
    {
        fragments = [new TextFragment(value, color)];
        Length = value.Length;
    }

    public static implicit operator Text(string value) => new(value, null);

    public static Text operator +(Text left, Text right)
    {
        var count = left.fragments.Count + right.fragments.Count;
        var length = left.Length + right.Length;

        var newText = new Text(count, length);

        newText.fragments.AddRange(left.fragments);
        newText.fragments.AddRange(right.fragments);

        return newText;
    }

    internal void Write()
    {
        foreach (var frag in fragments)
        {
            if (!frag.Color.HasValue)
            {
                Console.Write(frag.Value);
                continue;
            }

            Console.ForegroundColor = frag.Color.Value;
            Console.Write(frag.Value);
            Console.ResetColor();
        }
    }
}

internal readonly record struct TextFragment(string Value, ConsoleColor? Color);
