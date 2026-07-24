using System.Buffers.Binary;
using System.IO.Compression;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;

internal static class Program
{
    private const int Success = 0;
    private const int ValidationFailure = 1;
    private const int UsageError = 2;

    private static readonly Guid EmbeddedSourceKind =
        new("0E8A571B-6926-466E-B4AD-8AB04611F5FE");

    private static readonly Guid Sha1Algorithm =
        new("FF1816EC-AA5E-4D10-87F7-6F4963833460");

    private static readonly Guid Sha256Algorithm =
        new("8829D00F-11B8-4213-878B-770E8597AC16");

    private static readonly HashSet<string> SourceExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".fs",
            ".fsi",
            ".fsx",
            ".cs",
            ".vb"
        };

    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        var options = ParseArguments(args);

        if (options.ShowHelp)
        {
            Ui.Configure(options.DisableColor);
            PrintUsage();
            return Success;
        }

        if (string.IsNullOrWhiteSpace(options.AssemblyPath))
        {
            Ui.Configure(options.DisableColor);
            Ui.Error("No assembly was provided.");
            Console.WriteLine();
            PrintUsage();
            return UsageError;
        }

        Ui.Configure(options.DisableColor);

        var assemblyPath = Path.GetFullPath(options.AssemblyPath);

        Ui.PrintBanner(
            "Embedded Source Validator",
            $"Inspecting {Path.GetFileName(assemblyPath)}");

        Ui.WriteProperty("Assembly", assemblyPath);

        if (!File.Exists(assemblyPath))
        {
            Console.WriteLine();
            Ui.Error($"Assembly not found: {assemblyPath}");
            return UsageError;
        }

        try
        {
            return ValidateAssembly(
                assemblyPath,
                options.ExpectedSources);
        }
        catch (BadImageFormatException exception)
        {
            Console.WriteLine();
            Ui.Error($"Not a valid managed assembly: {exception.Message}");
            return ValidationFailure;
        }
        catch (IOException exception)
        {
            Console.WriteLine();
            Ui.Error($"Unable to read the assembly: {exception.Message}");
            return ValidationFailure;
        }
        catch (UnauthorizedAccessException exception)
        {
            Console.WriteLine();
            Ui.Error($"Unable to access the assembly: {exception.Message}");
            return ValidationFailure;
        }
        catch (Exception exception)
        {
            Console.WriteLine();
            Ui.Error($"Unexpected error: {exception.Message}");
            return ValidationFailure;
        }
    }

    private static int ValidateAssembly(
        string assemblyPath,
        IReadOnlyCollection<string> expectedSources)
    {
        using var assemblyStream = File.OpenRead(assemblyPath);
        using var peReader = new PEReader(assemblyStream);

        if (!peReader.HasMetadata)
        {
            Console.WriteLine();
            Ui.Error("The file does not contain .NET metadata.");
            return ValidationFailure;
        }

        var embeddedPdbEntries = peReader
            .ReadDebugDirectory()
            .Where(entry =>
                entry.Type == DebugDirectoryEntryType.EmbeddedPortablePdb)
            .ToArray();

        Console.WriteLine();
        Ui.Section("Debug information");

        if (embeddedPdbEntries.Length == 0)
        {
            Ui.Result(
                ResultStatus.Fail,
                "PDB",
                "No embedded portable PDB was found.");

            Ui.PrintSummary(
                embeddedPdbFound: false,
                sourceDocuments: 0,
                embeddedDocuments: 0,
                generatedDocuments: 0,
                warnings: 0,
                failures: 1,
                skipped: 0);

            return ValidationFailure;
        }

        Ui.Result(
            ResultStatus.Pass,
            "PDB",
            "Embedded portable PDB found.");

        if (embeddedPdbEntries.Length > 1)
        {
            Ui.Result(
                ResultStatus.Warning,
                "PDB",
                $"Found {embeddedPdbEntries.Length} embedded PDB entries; " +
                "only the first will be validated.");
        }

        using var pdbProvider =
            peReader.ReadEmbeddedPortablePdbDebugDirectoryData(
                embeddedPdbEntries[0]);

        var pdbReader = pdbProvider.GetMetadataReader();

        var results = new List<DocumentResult>();
        var skippedDocuments = new List<string>();

        foreach (var documentHandle in pdbReader.Documents)
        {
            var document = pdbReader.GetDocument(documentHandle);
            var documentName = pdbReader.GetString(document.Name);

            if (IsSyntheticDocument(documentName))
            {
                skippedDocuments.Add(documentName);
                continue;
            }

            if (!IsSourceDocument(documentName))
            {
                continue;
            }

            results.Add(
                ValidateDocument(
                    pdbReader,
                    documentHandle,
                    document,
                    documentName));
        }

        Console.WriteLine();
        Ui.Section("Embedded documents");

        if (results.Count == 0)
        {
            Ui.Result(
                ResultStatus.Fail,
                "SOURCE",
                "No source documents were found in the embedded PDB.");

            Ui.PrintSummary(
                embeddedPdbFound: true,
                sourceDocuments: 0,
                embeddedDocuments: 0,
                generatedDocuments: 0,
                warnings: 0,
                failures: 1,
                skipped: skippedDocuments.Count);

            return ValidationFailure;
        }

        foreach (var result in results
                     .OrderBy(result => result.IsGenerated)
                     .ThenBy(result => result.Path))
        {
            PrintDocumentResult(result);
        }

        foreach (var skippedDocument in skippedDocuments)
        {
            Ui.DocumentResult(
                ResultStatus.Skip,
                "SYNTHETIC",
                DisplayPath(skippedDocument),
                null,
                "Ignored compiler-generated document entry");
        }

        var missingExpectedSources = expectedSources
            .Where(expected =>
                !results.Any(result =>
                    MatchesExpectedSource(result.Path, expected)))
            .ToArray();

        if (expectedSources.Count > 0)
        {
            Console.WriteLine();
            Ui.Section("Expected documents");

            foreach (var expectedSource in expectedSources)
            {
                var found = !missingExpectedSources.Contains(
                    expectedSource,
                    StringComparer.OrdinalIgnoreCase);

                Ui.Result(
                    found ? ResultStatus.Pass : ResultStatus.Fail,
                    "EXPECTED",
                    expectedSource);
            }
        }

        var failures = results.Count(result => !result.IsValid);
        var warnings = results.Count(result => result.HasWarning);
        var embeddedDocuments = results.Count(result => result.IsEmbedded);
        var generatedDocuments = results.Count(result => result.IsGenerated);

        failures += missingExpectedSources.Length;

        Ui.PrintSummary(
            embeddedPdbFound: true,
            sourceDocuments: results.Count,
            embeddedDocuments: embeddedDocuments,
            generatedDocuments: generatedDocuments,
            warnings: warnings,
            failures: failures,
            skipped: skippedDocuments.Count);

        if (failures > 0)
        {
            Ui.FinalStatus(
                success: false,
                "Embedded source validation failed.");

            return ValidationFailure;
        }

        Ui.FinalStatus(
            success: true,
            warnings > 0
                ? "Validation passed with warnings."
                : "All source documents are embedded and valid.");

        return Success;
    }

    private static DocumentResult ValidateDocument(
        MetadataReader pdbReader,
        DocumentHandle documentHandle,
        Document document,
        string documentName)
    {
        var embeddedSourceEntries = pdbReader
            .GetCustomDebugInformation(documentHandle)
            .Select(pdbReader.GetCustomDebugInformation)
            .Where(debugInformation =>
                !debugInformation.Kind.IsNil &&
                pdbReader.GetGuid(debugInformation.Kind) ==
                EmbeddedSourceKind)
            .ToArray();

        if (embeddedSourceEntries.Length == 0)
        {
            return DocumentResult.Failure(
                documentName,
                "No embedded source record was found.");
        }

        if (embeddedSourceEntries.Length > 1)
        {
            return DocumentResult.Failure(
                documentName,
                $"Found {embeddedSourceEntries.Length} embedded source records.");
        }

        try
        {
            var embeddedBlob = pdbReader.GetBlobBytes(
                embeddedSourceEntries[0].Value);

            var sourceBytes = DecodeEmbeddedSource(embeddedBlob);

            var checksum = ValidateChecksum(
                pdbReader,
                document,
                sourceBytes);

            return new DocumentResult(
                Path: documentName,
                IsGenerated: IsGeneratedDocument(documentName),
                IsEmbedded: true,
                SourceLength: sourceBytes.Length,
                IsValid: checksum.IsValid,
                HasWarning: checksum.HasWarning,
                ChecksumDescription: checksum.Description,
                Error: checksum.Error);
        }
        catch (Exception exception)
            when (exception is InvalidDataException or IOException)
        {
            return DocumentResult.Failure(
                documentName,
                $"Embedded source is invalid: {exception.Message}");
        }
    }

    private static byte[] DecodeEmbeddedSource(byte[] blob)
    {
        if (blob.Length < sizeof(int))
        {
            throw new InvalidDataException(
                "The embedded source blob is shorter than four bytes.");
        }

        var declaredUncompressedSize =
            BinaryPrimitives.ReadInt32LittleEndian(blob);

        var content = blob.AsSpan(sizeof(int));

        if (declaredUncompressedSize < 0)
        {
            throw new InvalidDataException(
                $"Unsupported embedded source format: " +
                $"{declaredUncompressedSize}.");
        }

        // Zero means the source is stored without compression.
        if (declaredUncompressedSize == 0)
        {
            return content.ToArray();
        }

        using var compressedStream =
            new MemoryStream(content.ToArray(), writable: false);

        using var decompressionStream =
            new DeflateStream(
                compressedStream,
                CompressionMode.Decompress);

        using var outputStream =
            new MemoryStream(declaredUncompressedSize);

        decompressionStream.CopyTo(outputStream);

        var sourceBytes = outputStream.ToArray();

        if (sourceBytes.Length != declaredUncompressedSize)
        {
            throw new InvalidDataException(
                $"Expected {declaredUncompressedSize} decompressed bytes, " +
                $"but found {sourceBytes.Length}.");
        }

        return sourceBytes;
    }

    private static ChecksumResult ValidateChecksum(
        MetadataReader pdbReader,
        Document document,
        byte[] sourceBytes)
    {
        if (document.Hash.IsNil || document.HashAlgorithm.IsNil)
        {
            return ChecksumResult.Warning("checksum unavailable");
        }

        var algorithmId =
            pdbReader.GetGuid(document.HashAlgorithm);

        var expectedHash =
            pdbReader.GetBlobBytes(document.Hash);

        byte[] actualHash;
        string algorithmName;

        if (algorithmId == Sha256Algorithm)
        {
            actualHash = SHA256.HashData(sourceBytes);
            algorithmName = "SHA-256";
        }
        else if (algorithmId == Sha1Algorithm)
        {
            actualHash = SHA1.HashData(sourceBytes);
            algorithmName = "SHA-1";
        }
        else
        {
            return ChecksumResult.Warning(
                $"unsupported checksum algorithm: {algorithmId}");
        }

        if (!CryptographicOperations.FixedTimeEquals(
                actualHash,
                expectedHash))
        {
            return ChecksumResult.Failure(
                $"{algorithmName} checksum mismatch");
        }

        return ChecksumResult.Passed(
            $"{algorithmName} verified");
    }

    private static void PrintDocumentResult(DocumentResult result)
    {
        var category = result.IsGenerated
            ? "GENERATED"
            : "SOURCE";

        if (!result.IsValid)
        {
            Ui.DocumentResult(
                ResultStatus.Fail,
                category,
                DisplayPath(result.Path),
                result.SourceLength,
                result.Error ?? "Validation failed");

            return;
        }

        Ui.DocumentResult(
            result.HasWarning
                ? ResultStatus.Warning
                : ResultStatus.Pass,
            category,
            DisplayPath(result.Path),
            result.SourceLength,
            result.ChecksumDescription);
    }

    private static CliOptions ParseArguments(string[] args)
    {
        if (args.Length == 0)
        {
            return new CliOptions(
                AssemblyPath: null,
                ExpectedSources: [],
                DisableColor: false,
                ShowHelp: false);
        }

        string? assemblyPath = null;
        var expectedSources = new List<string>();
        var disableColor = false;
        var showHelp = false;

        foreach (var argument in args)
        {
            switch (argument)
            {
                case "-h":
                case "--help":
                    showHelp = true;
                    break;

                case "--no-color":
                    disableColor = true;
                    break;

                default:
                    if (assemblyPath is null)
                    {
                        assemblyPath = argument;
                    }
                    else
                    {
                        expectedSources.Add(NormalizePath(argument));
                    }

                    break;
            }
        }

        return new CliOptions(
            AssemblyPath: assemblyPath,
            ExpectedSources: expectedSources,
            DisableColor: disableColor,
            ShowHelp: showHelp);
    }

    private static bool IsSourceDocument(string path)
    {
        var extension = Path.GetExtension(path);
        return SourceExtensions.Contains(extension);
    }

    private static bool IsGeneratedDocument(string path)
    {
        var normalizedPath = $"/{NormalizePath(path).TrimStart('/')}";

        return normalizedPath.Contains(
            "/obj/",
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSyntheticDocument(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        var filename = GetFilename(path);

        return filename.Equals(
                   "unknown",
                   StringComparison.OrdinalIgnoreCase)
               || filename.Equals(
                   "<unknown>",
                   StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesExpectedSource(
        string documentPath,
        string expectedSource)
    {
        var normalizedDocument = NormalizePath(documentPath);
        var normalizedExpected = NormalizePath(expectedSource);

        if (normalizedExpected.Contains('/'))
        {
            return normalizedDocument.EndsWith(
                normalizedExpected,
                StringComparison.OrdinalIgnoreCase);
        }

        return GetFilename(normalizedDocument).Equals(
            normalizedExpected,
            StringComparison.OrdinalIgnoreCase);
    }

    private static string DisplayPath(string path)
    {
        var normalized = NormalizePath(path);
        var currentDirectory = NormalizePath(Environment.CurrentDirectory)
            .TrimEnd('/');

        if (normalized.StartsWith(
                currentDirectory + "/",
                StringComparison.OrdinalIgnoreCase))
        {
            return normalized[(currentDirectory.Length + 1)..];
        }

        var sourceIndex = normalized.IndexOf(
            "/src/",
            StringComparison.OrdinalIgnoreCase);

        if (sourceIndex >= 0)
        {
            return normalized[(sourceIndex + 1)..];
        }

        var objectIndex = normalized.IndexOf(
            "/obj/",
            StringComparison.OrdinalIgnoreCase);

        if (objectIndex >= 0)
        {
            return normalized[(objectIndex + 1)..];
        }

        return normalized;
    }

    private static string NormalizePath(string path)
    {
        return path
            .Replace('\\', '/')
            .Trim();
    }

    private static string GetFilename(string path)
    {
        var normalizedPath = NormalizePath(path);
        var lastSeparator = normalizedPath.LastIndexOf('/');

        return lastSeparator >= 0
            ? normalizedPath[(lastSeparator + 1)..]
            : normalizedPath;
    }

    private static void PrintUsage()
    {
        Ui.Section("Usage");

        Console.WriteLine(
            """
              VerifyEmbeddedSources <assembly.dll> [expected-source ...] [options]

            Examples:

              VerifyEmbeddedSources Incom.Importer.Models.dll

              VerifyEmbeddedSources Incom.Importer.Models.dll \
                Constants.fs Models.fs

              VerifyEmbeddedSources Incom.Importer.CapturingFramework.dll \
                EventProducer.fs Validators/AzureBlobValidator.fs

            Options:

              --no-color    Disable ANSI colors
              -h, --help    Show this help

            Expected source arguments are optional. When provided, each filename
            or path suffix must appear in the embedded portable PDB.
            """);
    }

    private sealed record CliOptions(
        string? AssemblyPath,
        IReadOnlyCollection<string> ExpectedSources,
        bool DisableColor,
        bool ShowHelp);

    private sealed record DocumentResult(
        string Path,
        bool IsGenerated,
        bool IsEmbedded,
        int SourceLength,
        bool IsValid,
        bool HasWarning,
        string ChecksumDescription,
        string? Error)
    {
        public static DocumentResult Failure(
            string path,
            string error)
        {
            return new DocumentResult(
                Path: path,
                IsGenerated: IsGeneratedDocument(path),
                IsEmbedded: false,
                SourceLength: 0,
                IsValid: false,
                HasWarning: false,
                ChecksumDescription: "not checked",
                Error: error);
        }
    }

    private sealed record ChecksumResult(
        bool IsValid,
        bool HasWarning,
        string Description,
        string? Error)
    {
        public static ChecksumResult Passed(string description)
        {
            return new ChecksumResult(
                IsValid: true,
                HasWarning: false,
                Description: description,
                Error: null);
        }

        public static ChecksumResult Warning(string description)
        {
            return new ChecksumResult(
                IsValid: true,
                HasWarning: true,
                Description: description,
                Error: null);
        }

        public static ChecksumResult Failure(string error)
        {
            return new ChecksumResult(
                IsValid: false,
                HasWarning: false,
                Description: "checksum failed",
                Error: error);
        }
    }
}

internal enum ResultStatus
{
    Pass,
    Warning,
    Fail,
    Skip
}

internal static class Ui
{
    private const string Reset = "\e[0m";
    private const string Bold = "\e[1m";
    private const string Dim = "\e[2m";

    private const string Green = "\e[32m";
    private const string Yellow = "\e[33m";
    private const string Red = "\e[31m";
    private const string Cyan = "\e[36m";
    private const string Blue = "\e[34m";
    private const string Gray = "\e[90m";

    private static bool _colorsEnabled;

    public static void Configure(bool disableColor)
    {
        var noColorEnvironment =
            !string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable("NO_COLOR"));

        var dumbTerminal =
            string.Equals(
                Environment.GetEnvironmentVariable("TERM"),
                "dumb",
                StringComparison.OrdinalIgnoreCase);

        _colorsEnabled =
            !disableColor &&
            !noColorEnvironment &&
            !dumbTerminal &&
            !Console.IsOutputRedirected;
    }

    public static void PrintBanner(
        string title,
        string subtitle)
    {
        const int width = 72;

        Console.WriteLine(
            Color(
                "╭" + new string('─', width - 2) + "╮",
                Cyan));

        Console.WriteLine(
            Color("│", Cyan) +
            Center(title, width - 2, Bold + Cyan) +
            Color("│", Cyan));

        Console.WriteLine(
            Color("│", Cyan) +
            Center(subtitle, width - 2, Dim) +
            Color("│", Cyan));

        Console.WriteLine(
            Color(
                "╰" + new string('─', width - 2) + "╯",
                Cyan));
    }

    public static void Section(string title)
    {
        Console.WriteLine(
            Color("── ", Gray) +
            Color(title, Bold + Blue) +
            Color(
                " " + new string('─', Math.Max(1, 56 - title.Length)),
                Gray));
    }

    public static void WriteProperty(
        string name,
        string value)
    {
        Console.WriteLine(
            $"  {Color(name.PadRight(12), Gray)} " +
            Color(value, Cyan));
    }

    public static void Result(
        ResultStatus status,
        string category,
        string message)
    {
        Console.WriteLine(
            $"  {Badge(status)} " +
            $"{Color(category.PadRight(10), Gray)} " +
            message);
    }

    public static void DocumentResult(
        ResultStatus status,
        string category,
        string path,
        int? size,
        string details)
    {
        const int pathWidth = 58;

        var displayedPath = Truncate(path, pathWidth);
        var sizeText = size.HasValue
            ? FormatBytes(size.Value).PadLeft(9)
            : new string(' ', 9);

        Console.WriteLine(
            $"  {Badge(status)} " +
            $"{Color(category.PadRight(10), Gray)} " +
            $"{displayedPath.PadRight(pathWidth)} " +
            $"{Color(sizeText, Cyan)}  " +
            Color(details, DetailColor(status)));
    }

    public static void PrintSummary(
        bool embeddedPdbFound,
        int sourceDocuments,
        int embeddedDocuments,
        int generatedDocuments,
        int warnings,
        int failures,
        int skipped)
    {
        Console.WriteLine();
        Section("Summary");

        WriteSummaryRow(
            "Embedded PDB",
            embeddedPdbFound ? "Yes" : "No",
            embeddedPdbFound
                ? ResultStatus.Pass
                : ResultStatus.Fail);

        WriteSummaryRow(
            "Documents",
            sourceDocuments.ToString(),
            ResultStatus.Pass);

        WriteSummaryRow(
            "Embedded",
            embeddedDocuments.ToString(),
            embeddedDocuments == sourceDocuments
                ? ResultStatus.Pass
                : ResultStatus.Fail);

        WriteSummaryRow(
            "Generated",
            generatedDocuments.ToString(),
            ResultStatus.Skip);

        WriteSummaryRow(
            "Warnings",
            warnings.ToString(),
            warnings > 0
                ? ResultStatus.Warning
                : ResultStatus.Pass);

        WriteSummaryRow(
            "Failures",
            failures.ToString(),
            failures > 0
                ? ResultStatus.Fail
                : ResultStatus.Pass);

        WriteSummaryRow(
            "Skipped",
            skipped.ToString(),
            ResultStatus.Skip);
    }

    public static void FinalStatus(
        bool success,
        string message)
    {
        Console.WriteLine();

        var color = success ? Green : Red;
        var icon = success ? "✔" : "✘";
        var label = success ? "SUCCESS" : "FAILED";

        Console.WriteLine(
            Color(
                $"  {icon} {label}: {message}",
                Bold + color));

        Console.WriteLine();
    }

    public static void Error(string message)
    {
        Console.Error.WriteLine(
            Color($"  ✘ ERROR: {message}", Bold + Red));
    }

    private static void WriteSummaryRow(
        string label,
        string value,
        ResultStatus status)
    {
        Console.WriteLine(
            $"  {Color(label.PadRight(16), Gray)} " +
            $"{Badge(status)} " +
            Color(value, DetailColor(status)));
    }

    private static string Badge(ResultStatus status)
    {
        return status switch
        {
            ResultStatus.Pass =>
                Color("✔ PASS", Bold + Green),

            ResultStatus.Warning =>
                Color("⚠ WARN", Bold + Yellow),

            ResultStatus.Fail =>
                Color("✘ FAIL", Bold + Red),

            ResultStatus.Skip =>
                Color("↷ SKIP", Bold + Gray),

            _ => "     "
        };
    }

    private static string DetailColor(ResultStatus status)
    {
        return status switch
        {
            ResultStatus.Pass => Green,
            ResultStatus.Warning => Yellow,
            ResultStatus.Fail => Red,
            ResultStatus.Skip => Gray,
            _ => Reset
        };
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024d:0.0} KB";
        }

        return $"{bytes / (1024d * 1024d):0.0} MB";
    }

    private static string Truncate(
        string value,
        int maximumLength)
    {
        if (value.Length <= maximumLength)
        {
            return value;
        }

        if (maximumLength <= 1)
        {
            return "…";
        }

        return "…" + value[^Math.Max(1, maximumLength - 1)..];
    }

    private static string Center(
        string value,
        int width,
        string formatting)
    {
        var leftPadding = Math.Max(0, (width - value.Length) / 2);
        var rightPadding = Math.Max(
            0,
            width - value.Length - leftPadding);

        return new string(' ', leftPadding) +
               Color(value, formatting) +
               new string(' ', rightPadding);
    }

    private static string Color(
        string value,
        string formatting)
    {
        return _colorsEnabled
            ? formatting + value + Reset
            : value;
    }
}