<#
.SYNOPSIS
    Harkins Collector v3.0 - Forensic triage collector (Velociraptor/KAPE-style).

.DESCRIPTION
    Collects:
      * Event logs (EVTX) - parse downstream with EvtxECmd
      * Raw forensic artifacts preserved in original directory layout under <out>\C\
        (Prefetch -> PECmd, Amcache -> AmcacheParser, SYSTEM hive -> AppCompatCacheParser/RECmd,
         NTUSER/UsrClass -> RECmd/SBECmd, $MFT/$LogFile/$J -> MFTECmd, SRUM -> SrumECmd,
         JumpLists -> JLECmd, LNK -> LECmd, ActivitiesCache -> WxTCmd, RecycleBin -> RBCmd,
         Browser history -> SQLECmd)
      * Live response output as CSV/JSON for machine parsing
      * manifest.json with provenance + SHA256 of every collected file

    Locked files are copied from a VSS snapshot (created at runtime), with an
    esentutl /y /vss fallback. Everything is zipped with ZIP64 support.

.NOTES
    Run elevated for full collection.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = "C:\ForensicLogs",
    [switch]$NoZip,
    [switch]$SkipEventLogs,          # debug/testing: skip EVTX export
    [switch]$SkipRawArtifacts,       # debug/testing: skip raw file collection
    [long]$MaxUsnJrnlBytes = 2GB     # cap for sparse $UsnJrnl:$J tail copy
)

# -------------------------------------------------------
# Banner
# -------------------------------------------------------
Write-Host @"

██╗  ██╗ █████╗ ██████╗ ██╗  ██╗██╗███╗   ██╗███████╗
██║  ██║██╔══██╗██╔══██╗██║ ██╔╝██║████╗  ██║██╔════╝
███████║███████║██████╔╝█████╔╝ ██║██╔██╗ ██║███████╗
██╔══██║██╔══██║██╔══██╗██╔═██╗ ██║██║╚██╗██║╚════██║
██║  ██║██║  ██║██║  ██║██║  ██╗██║██║ ╚████║███████║
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝

 ██████╗  ██████╗ ██╗     ██╗     ███████╗ ██████╗████████╗ ██████╗ ██████╗ 
██╔════╝ ██╔═══██╗██║     ██║     ██╔════╝██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
██║      ██║   ██║██║     ██║     █████╗  ██║        ██║   ██║   ██║██████╔╝
██║      ██║   ██║██║     ██║     ██╔══╝  ██║        ██║   ██║   ██║██╔══██╗
╚██████╗ ╚██████╔╝███████╗███████╗███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║
 ╚═════╝  ╚═════╝ ╚══════╝╚══════╝╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

 
===============================================================
[ HARKINS COLLECTOR v3.0 ]
[ FORENSIC TRIAGE & INCIDENT RESPONSE TOOL ]
===============================================================

[ STATUS ] Initializing forensic collection...
[ USER   ] $env:USERNAME
[ HOST   ] $env:COMPUTERNAME
[ TIME   ] $(Get-Date)

"@ -ForegroundColor Cyan

Start-Sleep -Seconds 1
Write-Host "[*] Initializing Collection..." -ForegroundColor Yellow

# -------------------------------------------------------
# Admin check
# -------------------------------------------------------
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $IsAdmin) {
    Write-Host "[!] Warning: Not elevated. Raw artifacts (hives, `$MFT, Amcache, SRUM), VSS and Security log WILL fail." -ForegroundColor Yellow
}

# -------------------------------------------------------
# Paths / layout (KAPE-style: raw files preserved under <out>\C\)
# -------------------------------------------------------
$ComputerName   = $env:COMPUTERNAME
$CollectionStart = Get-Date
$CurrentDate    = Get-Date -Format "yyyyMMdd_HHmmss"
$FolderName     = "$ComputerName`_$CurrentDate"
$BaseFolder     = Join-Path $OutputRoot $FolderName
$Script:RawRoot = Join-Path $BaseFolder "C"
$LogFolder      = Join-Path $BaseFolder "EventLogs"
$LiveFolder     = Join-Path $BaseFolder "LiveResponse"

foreach ($d in @($BaseFolder, $Script:RawRoot, $LogFolder, $LiveFolder)) {
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

# -------------------------------------------------------
# Manifest / helpers
# -------------------------------------------------------
$Script:Manifest = [System.Collections.Generic.List[object]]::new()
$Script:CollectorLog = Join-Path $BaseFolder "CollectorLog.txt"

function Write-Log {
    param([string]$Message, [string]$Color = "Gray")
    Write-Host $Message -ForegroundColor $Color
    "$(Get-Date -Format o)  $Message" | Out-File $Script:CollectorLog -Append -Encoding utf8
}

function Get-FileHashSafe {
    param($Path)
    try {
        if ($Path -and (Test-Path -LiteralPath $Path)) {
            return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        }
    } catch {}
    return $null
}

function Add-ManifestEntry {
    param(
        [string]$Artifact,
        [string]$Source,
        [string]$Destination,
        [string]$Method,
        [string]$Status,
        [string]$Error = $null,
        [long]$Size = 0,
        [string]$SHA256 = $null,
        [bool]$Truncated = $false
    )
    $Script:Manifest.Add([PSCustomObject]@{
        Artifact    = $Artifact
        Source      = $Source
        Destination = $Destination
        Method      = $Method
        Status      = $Status
        Error       = $Error
        SizeBytes   = $Size
        SHA256      = $SHA256
        Truncated   = $Truncated
        CollectedAt = (Get-Date -Format o)
    })
}

# -------------------------------------------------------
# VSS snapshot management
# -------------------------------------------------------
$Script:Shadow = $null           # CimInstance of Win32_ShadowCopy
$Script:ShadowDevice = $null     # e.g. \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7
$Script:ShadowAttempted = $false

function Get-ShadowDevice {
    # Creates a VSS snapshot of C:\ on first use. Returns device path or $null.
    if ($Script:ShadowAttempted) { return $Script:ShadowDevice }
    $Script:ShadowAttempted = $true
    if (-not $IsAdmin) {
        Write-Log "  [-] VSS snapshot skipped (not elevated)" "DarkYellow"
        return $null
    }
    try {
        Write-Log "  [*] Creating VSS snapshot of C:\ ..." "Cyan"
        $res = Invoke-CimMethod -ClassName Win32_ShadowCopy -Namespace root\cimv2 -MethodName Create `
            -Arguments @{ Volume = "C:\"; Context = "ClientAccessible" } -ErrorAction Stop
        if ($res.ReturnValue -eq 0 -and $res.ShadowID) {
            $Script:Shadow = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $res.ShadowID }
            if ($Script:Shadow) {
                $Script:ShadowDevice = $Script:Shadow.DeviceObject
                Write-Log "  [+] VSS snapshot created: $($Script:ShadowDevice)" "Green"
                return $Script:ShadowDevice
            }
        }
        Write-Log "  [-] VSS snapshot creation failed (ReturnValue=$($res.ReturnValue))" "Red"
    } catch {
        Write-Log "  [-] VSS snapshot creation failed: $_" "Red"
    }
    return $null
}

function Remove-ShadowSnapshot {
    if ($Script:Shadow) {
        try {
            $Script:Shadow | Remove-CimInstance -ErrorAction Stop
            Write-Log "[+] VSS snapshot removed." "Green"
        } catch {
            try {
                vssadmin delete shadows /shadow="$($Script:Shadow.ID)" /quiet 2>$null | Out-Null
                Write-Log "[+] VSS snapshot removed via vssadmin." "Green"
            } catch {
                Write-Log "[-] Could not remove VSS snapshot $($Script:Shadow.ID) - remove manually (vssadmin delete shadows)." "Yellow"
            }
        }
        $Script:Shadow = $null
        $Script:ShadowDevice = $null
    }
}

# -------------------------------------------------------
# Raw NTFS parser - extracts $MFT/$LogFile/$UsnJrnl etc. directly from the
# volume/snapshot device. Windows refuses CreateFile on NTFS metafiles even
# elevated with SeBackupPrivilege, so we parse the filesystem ourselves
# (same approach as Velociraptor/KAPE raw NTFS access).
# -------------------------------------------------------
if (-not ([System.Management.Automation.PSTypeName]'NtfsRawReader').Type) {
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public class NtfsRawReader : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    private FileStream _dev;
    private uint _bytesPerSector;
    private uint _bytesPerCluster;
    private uint _recordSize;
    private List<RunSeg> _mftRuns;

    private struct RunSeg { public ulong StartVcn; public ulong ClusterCount; public long Lcn; public bool Sparse; }

    public NtfsRawReader(string devicePath)
    {
        SafeFileHandle h = CreateFileW(devicePath, 2147483648u /*GENERIC_READ*/, 3u /*share R|W*/,
            IntPtr.Zero, 3u /*OPEN_EXISTING*/, 0u, IntPtr.Zero);
        if (h.IsInvalid)
            throw new IOException("CreateFileW failed on device: Win32=" + Marshal.GetLastWin32Error());
        _dev = new FileStream(h, FileAccess.Read);

        byte[] boot = ReadAt(0, 512);
        if (boot[3] != (byte)'N' || boot[4] != (byte)'T' || boot[5] != (byte)'F' || boot[6] != (byte)'S')
            throw new IOException("Not an NTFS volume (missing NTFS OEM id)");
        _bytesPerSector = BitConverter.ToUInt16(boot, 11);
        uint sectorsPerCluster = boot[13];
        _bytesPerCluster = _bytesPerSector * sectorsPerCluster;
        ulong mftLcn = BitConverter.ToUInt64(boot, 48);
        sbyte cpr = (sbyte)boot[64];
        _recordSize = cpr < 0 ? (uint)(1 << (-cpr)) : (uint)cpr * _bytesPerCluster;

        // Bootstrap: read MFT record 0, get $MFT's own $DATA runs
        byte[] rec0 = ReadAt((long)(mftLcn * _bytesPerCluster), (int)_recordSize);
        ApplyFixup(rec0);
        _mftRuns = new List<RunSeg>();
        foreach (AttrRef a in EnumAttrs(rec0, 0x80, null))
        {
            if (a.NonResident) _mftRuns.AddRange(DecodeRuns(rec0, a.RunOffset, a.StartVcn));
        }
        if (_mftRuns.Count == 0) throw new IOException("Could not locate $MFT data runs");
        // Follow ATTRIBUTE_LIST for heavily fragmented MFTs
        foreach (AttrRef al in EnumAttrs(rec0, 0x20, null))
        {
            byte[] listData = al.NonResident ? ReadNonResident(rec0, al) : SliceResident(rec0, al);
            foreach (ListEntry le in EnumListEntries(listData))
            {
                if (le.Type != 0x80 || le.RecordNum == 0) continue;
                byte[] ext = ReadMftRecord(le.RecordNum);
                foreach (AttrRef a2 in EnumAttrs(ext, 0x80, null))
                    if (a2.NonResident && a2.StartVcn > 0)
                        _mftRuns.AddRange(DecodeRuns(ext, a2.RunOffset, a2.StartVcn));
            }
            _mftRuns.Sort(delegate(RunSeg x, RunSeg y) { return x.StartVcn.CompareTo(y.StartVcn); });
        }
    }

    private byte[] ReadAt(long offset, int count)
    {
        byte[] buf = new byte[count];
        _dev.Seek(offset, SeekOrigin.Begin);
        int total = 0;
        while (total < count)
        {
            int n = _dev.Read(buf, total, count - total);
            if (n <= 0) break;
            total += n;
        }
        return buf;
    }

    private static void ApplyFixup(byte[] rec)
    {
        if (rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E')
            throw new IOException("Bad FILE record signature");
        ushort usaOff = BitConverter.ToUInt16(rec, 4);
        ushort usaCount = BitConverter.ToUInt16(rec, 6);
        for (int i = 1; i < usaCount; i++)
        {
            int sectorEnd = i * 512 - 2;
            if (sectorEnd + 1 >= rec.Length) break;
            rec[sectorEnd] = rec[usaOff + i * 2];
            rec[sectorEnd + 1] = rec[usaOff + i * 2 + 1];
        }
    }

    public byte[] ReadMftRecord(ulong recordNum)
    {
        long byteOff = (long)recordNum * _recordSize;
        long vcn = byteOff / _bytesPerCluster;
        long within = byteOff % _bytesPerCluster;
        foreach (RunSeg r in _mftRuns)
        {
            if ((ulong)vcn >= r.StartVcn && (ulong)vcn < r.StartVcn + r.ClusterCount)
            {
                long dev = (r.Lcn + (vcn - (long)r.StartVcn)) * _bytesPerCluster + within;
                byte[] rec = ReadAt(dev, (int)_recordSize);
                ApplyFixup(rec);
                return rec;
            }
        }
        throw new IOException("MFT record " + recordNum + " not mapped");
    }

    private struct AttrRef
    {
        public uint Type; public bool NonResident; public string Name;
        public int Offset; public uint Length;
        public ulong StartVcn; public ulong EndVcn; public int RunOffset;
        public ulong RealSize;
        public int ValueOffset; public uint ValueLength;
    }

    private static IEnumerable<AttrRef> EnumAttrs(byte[] rec, uint wantType, string wantName)
    {
        int off = BitConverter.ToUInt16(rec, 20);
        while (off + 8 <= rec.Length)
        {
            uint type = BitConverter.ToUInt32(rec, off);
            if (type == 0xFFFFFFFF) break;
            uint len = BitConverter.ToUInt32(rec, off + 4);
            if (len == 0 || off + len > rec.Length) break;
            if (type == wantType)
            {
                AttrRef a = new AttrRef();
                a.Type = type; a.Offset = off; a.Length = len;
                a.NonResident = rec[off + 8] != 0;
                byte nameLen = rec[off + 9];
                ushort nameOff = BitConverter.ToUInt16(rec, off + 10);
                a.Name = nameLen > 0 ? Encoding.Unicode.GetString(rec, off + nameOff, nameLen * 2) : "";
                if (a.NonResident)
                {
                    a.StartVcn = BitConverter.ToUInt64(rec, off + 16);
                    a.EndVcn = BitConverter.ToUInt64(rec, off + 24);
                    a.RunOffset = off + BitConverter.ToUInt16(rec, off + 32);
                    a.RealSize = BitConverter.ToUInt64(rec, off + 48);
                }
                else
                {
                    a.ValueLength = BitConverter.ToUInt32(rec, off + 16);
                    a.ValueOffset = off + BitConverter.ToUInt16(rec, off + 20);
                }
                if (wantName == null || string.Equals(a.Name, wantName, StringComparison.OrdinalIgnoreCase))
                    yield return a;
            }
            off += (int)len;
        }
    }

    private static List<RunSeg> DecodeRuns(byte[] rec, int runOff, ulong startVcn)
    {
        List<RunSeg> runs = new List<RunSeg>();
        int p = runOff;
        long lcn = 0;
        ulong vcn = startVcn;
        while (p < rec.Length && rec[p] != 0)
        {
            int lenSize = rec[p] & 0x0F;
            int offSize = (rec[p] >> 4) & 0x0F;
            p++;
            ulong count = 0;
            for (int i = 0; i < lenSize; i++) count |= (ulong)rec[p + i] << (8 * i);
            p += lenSize;
            if (offSize == 0)
            {
                RunSeg sp = new RunSeg(); sp.StartVcn = vcn; sp.ClusterCount = count; sp.Lcn = 0; sp.Sparse = true;
                runs.Add(sp);
            }
            else
            {
                long delta = 0;
                for (int i = 0; i < offSize; i++) delta |= (long)rec[p + i] << (8 * i);
                if ((rec[p + offSize - 1] & 0x80) != 0)
                    for (int i = offSize; i < 8; i++) delta |= (long)0xFF << (8 * i); // sign-extend
                p += offSize;
                lcn += delta;
                RunSeg rs = new RunSeg(); rs.StartVcn = vcn; rs.ClusterCount = count; rs.Lcn = lcn; rs.Sparse = false;
                runs.Add(rs);
            }
            vcn += count;
        }
        return runs;
    }

    private struct ListEntry { public uint Type; public string Name; public ulong StartVcn; public ulong RecordNum; }

    private static IEnumerable<ListEntry> EnumListEntries(byte[] list)
    {
        int off = 0;
        while (off + 26 <= list.Length)
        {
            uint type = BitConverter.ToUInt32(list, off);
            ushort entryLen = BitConverter.ToUInt16(list, off + 4);
            if (type == 0 || entryLen == 0) break;
            ListEntry e = new ListEntry();
            e.Type = type;
            byte nameLen = list[off + 6];
            byte nameOff = list[off + 7];
            e.Name = nameLen > 0 ? Encoding.Unicode.GetString(list, off + nameOff, nameLen * 2) : "";
            e.StartVcn = BitConverter.ToUInt64(list, off + 8);
            e.RecordNum = BitConverter.ToUInt64(list, off + 16) & 0x0000FFFFFFFFFFFFUL;
            yield return e;
            off += entryLen;
        }
    }

    private byte[] SliceResident(byte[] rec, AttrRef a)
    {
        byte[] data = new byte[a.ValueLength];
        Buffer.BlockCopy(rec, a.ValueOffset, data, 0, (int)a.ValueLength);
        return data;
    }

    private byte[] ReadNonResident(byte[] rec, AttrRef a)
    {
        List<RunSeg> runs = DecodeRuns(rec, a.RunOffset, a.StartVcn);
        using (MemoryStream ms = new MemoryStream())
        {
            foreach (RunSeg r in runs)
            {
                int bytes = (int)(r.ClusterCount * _bytesPerCluster);
                if (r.Sparse) ms.Write(new byte[bytes], 0, bytes);
                else ms.Write(ReadAt(r.Lcn * _bytesPerCluster, bytes), 0, bytes);
            }
            byte[] all = ms.ToArray();
            if (a.RealSize > 0 && a.RealSize < (ulong)all.Length)
            {
                byte[] trimmed = new byte[a.RealSize];
                Buffer.BlockCopy(all, 0, trimmed, 0, (int)a.RealSize);
                return trimmed;
            }
            return all;
        }
    }

    private bool GetStream(ulong recordNum, string streamName, out List<RunSeg> runs, out ulong realSize, out byte[] resident)
    {
        runs = new List<RunSeg>(); realSize = 0; resident = null;
        byte[] rec = ReadMftRecord(recordNum);
        bool found = false;
        foreach (AttrRef a in EnumAttrs(rec, 0x80, streamName))
        {
            found = true;
            if (!a.NonResident) { resident = SliceResident(rec, a); realSize = a.ValueLength; return true; }
            if (a.StartVcn == 0) realSize = a.RealSize;
            runs.AddRange(DecodeRuns(rec, a.RunOffset, a.StartVcn));
        }
        foreach (AttrRef al in EnumAttrs(rec, 0x20, null))
        {
            byte[] listData = al.NonResident ? ReadNonResident(rec, al) : SliceResident(rec, al);
            foreach (ListEntry le in EnumListEntries(listData))
            {
                if (le.Type != 0x80) continue;
                if (!string.Equals(le.Name ?? "", streamName ?? "", StringComparison.OrdinalIgnoreCase)) continue;
                if (le.RecordNum == recordNum && le.StartVcn == 0 && found) continue;
                byte[] ext = le.RecordNum == recordNum ? rec : ReadMftRecord(le.RecordNum);
                foreach (AttrRef a2 in EnumAttrs(ext, 0x80, streamName))
                {
                    if (a2.StartVcn != le.StartVcn) continue;
                    found = true;
                    if (a2.StartVcn == 0 && a2.RealSize > 0) realSize = a2.RealSize;
                    runs.AddRange(DecodeRuns(ext, a2.RunOffset, a2.StartVcn));
                }
            }
        }
        runs.Sort(delegate(RunSeg x, RunSeg y) { return x.StartVcn.CompareTo(y.StartVcn); });
        return found;
    }

    // Extract a $DATA stream to a file. skipSparse omits sparse regions (sane for $UsnJrnl:$J).
    public long ExtractToFile(ulong recordNum, string streamName, string destPath, bool skipSparse)
    {
        List<RunSeg> runs; ulong realSize; byte[] resident;
        if (!GetStream(recordNum, streamName, out runs, out realSize, out resident))
            throw new IOException("Stream not found: record " + recordNum + " name '" + streamName + "'");
        string dir = Path.GetDirectoryName(destPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
        using (FileStream outFs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 4194304))
        {
            if (resident != null) { outFs.Write(resident, 0, resident.Length); return resident.Length; }
            long written = 0;
            ulong logicalPos = 0;
            byte[] buf = new byte[4194304]; // multiple of cluster size
            foreach (RunSeg r in runs)
            {
                ulong runBytes = r.ClusterCount * _bytesPerCluster;
                if (realSize > 0 && logicalPos >= realSize) break;
                ulong wantFromRun = runBytes;
                if (realSize > 0 && logicalPos + runBytes > realSize) wantFromRun = realSize - logicalPos;
                if (r.Sparse)
                {
                    if (!skipSparse)
                    {
                        Array.Clear(buf, 0, buf.Length);
                        ulong zleft = wantFromRun;
                        while (zleft > 0) { int n = (int)Math.Min((ulong)buf.Length, zleft); outFs.Write(buf, 0, n); written += n; zleft -= (ulong)n; }
                    }
                    logicalPos += runBytes;
                    continue;
                }
                // Volume device reads must be sector/cluster aligned; trim at write time.
                _dev.Seek(r.Lcn * _bytesPerCluster, SeekOrigin.Begin);
                ulong remaining = wantFromRun;
                while (remaining > 0)
                {
                    ulong aligned = ((Math.Min((ulong)buf.Length, remaining) + _bytesPerCluster - 1) / _bytesPerCluster) * _bytesPerCluster;
                    int n = _dev.Read(buf, 0, (int)Math.Min(aligned, (ulong)buf.Length));
                    if (n <= 0) break;
                    int w = (int)Math.Min((ulong)n, remaining);
                    outFs.Write(buf, 0, w);
                    written += w; remaining -= (ulong)w;
                }
                logicalPos += runBytes;
            }
            return written;
        }
    }

    // Sequential chunked MFT scan for a FILE_NAME with the given parent record (e.g. $UsnJrnl under $Extend=11)
    public ulong FindRecordByName(ulong parentRecord, string name)
    {
        List<RunSeg> runs; ulong realSize; byte[] resident;
        GetStream(0, "", out runs, out realSize, out resident);
        ulong recordIndex = 0;
        int chunkClusters = Math.Max(1, (int)(4194304 / _bytesPerCluster));
        foreach (RunSeg r in runs)
        {
            if (r.Sparse) { recordIndex += r.ClusterCount * _bytesPerCluster / _recordSize; continue; }
            ulong clustersLeft = r.ClusterCount;
            long devOff = r.Lcn * _bytesPerCluster;
            while (clustersLeft > 0)
            {
                int take = (int)Math.Min((ulong)chunkClusters, clustersLeft);
                byte[] chunk = ReadAt(devOff, take * (int)_bytesPerCluster);
                for (int o = 0; o + (int)_recordSize <= chunk.Length; o += (int)_recordSize)
                {
                    ulong thisRecord = recordIndex++;
                    if (thisRecord * _recordSize >= realSize) return 0;
                    if (chunk[o] != (byte)'F' || chunk[o+1] != (byte)'I' || chunk[o+2] != (byte)'L' || chunk[o+3] != (byte)'E') continue;
                    byte[] rec = new byte[_recordSize];
                    Buffer.BlockCopy(chunk, o, rec, 0, (int)_recordSize);
                    try { ApplyFixup(rec); } catch { continue; }
                    ushort flags = BitConverter.ToUInt16(rec, 22);
                    if ((flags & 0x01) == 0) continue;                 // not in use
                    if (BitConverter.ToUInt64(rec, 32) != 0) continue; // extension record
                    foreach (AttrRef a in EnumAttrs(rec, 0x30, null))
                    {
                        if (a.NonResident) continue;
                        int v = a.ValueOffset;
                        ulong parentRef = BitConverter.ToUInt64(rec, v) & 0x0000FFFFFFFFFFFFUL;
                        if (parentRef != parentRecord) continue;
                        byte fnLen = rec[v + 64];
                        string fn = Encoding.Unicode.GetString(rec, v + 66, fnLen * 2);
                        if (string.Equals(fn, name, StringComparison.OrdinalIgnoreCase)) return thisRecord;
                    }
                }
                devOff += (long)take * _bytesPerCluster;
                clustersLeft -= (ulong)take;
            }
        }
        return 0;
    }

    public void Dispose() { if (_dev != null) _dev.Dispose(); }
}
'@
}

# -------------------------------------------------------
# Raw file copy engine (direct -> VSS stream -> esentutl /vss)
# -------------------------------------------------------
function Copy-FileStream {
    # Low-level stream copy; supports \\?\GLOBALROOT device paths and ADS.
    # If MaxTailBytes > 0 and the file is larger, only the tail is copied (sparse $J handling).
    param(
        [string]$Source,
        [string]$Destination,
        [long]$MaxTailBytes = 0
    )
    $truncated = $false
    $in = $null; $out = $null
    try {
        $in = New-Object System.IO.FileStream($Source, [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $destDir = Split-Path $Destination -Parent
        if (!(Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
        $out = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)

        if ($MaxTailBytes -gt 0 -and $in.Length -gt $MaxTailBytes) {
            # Sparse journal: real data lives at the tail. Align to 4096.
            $seekTo = [long][math]::Floor(($in.Length - $MaxTailBytes) / 4096) * 4096
            $in.Seek($seekTo, [System.IO.SeekOrigin]::Begin) | Out-Null
            $truncated = $true
        }

        $buffer = New-Object byte[] (4MB)
        while (($read = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $out.Write($buffer, 0, $read)
        }
        return @{ Success = $true; Truncated = $truncated }
    } finally {
        if ($in)  { $in.Dispose() }
        if ($out) { $out.Dispose() }
    }
}

function Copy-ArtifactFile {
    <#
        Copies one file into the KAPE-style layout under $Script:RawRoot,
        preserving its original path. Tries:
          1. Direct stream copy (share-friendly)
          2. VSS snapshot stream copy
          3. esentutl /y /vss (ESE/registry files)
        Records result + SHA256 in the manifest.
    #>
    param(
        [string]$SourcePath,     # must be a C:\ path (may include :ADS)
        [string]$ArtifactName,
        [long]$MaxTailBytes = 0
    )

    # Build destination: strip drive, sanitize ADS colon
    $rel = $SourcePath.Substring(3)
    $relSafe = $rel -replace ':', '_'
    $dest = Join-Path $Script:RawRoot $relSafe

    $result = $null
    $method = $null
    $errMsg = $null

    # --- Attempt 1: direct ---
    try {
        $directSrc = "\\?\$SourcePath"
        $result = Copy-FileStream -Source $directSrc -Destination $dest -MaxTailBytes $MaxTailBytes
        $method = "direct"
    } catch {
        $errMsg = $_.Exception.Message
    }

    # --- Attempt 2: VSS snapshot ---
    if (-not $result) {
        $shadow = Get-ShadowDevice
        if ($shadow) {
            try {
                $vssSrc = "$shadow\$rel"
                $result = Copy-FileStream -Source $vssSrc -Destination $dest -MaxTailBytes $MaxTailBytes
                $method = "vss"
                $errMsg = $null
            } catch {
                $errMsg = $_.Exception.Message
            }
        }
    }

    # --- Attempt 3: esentutl /y /vss (works for registry hives / ESE DBs) ---
    if (-not $result -and $IsAdmin -and $SourcePath -notmatch ':\$') {
        try {
            $destDir = Split-Path $dest -Parent
            if (!(Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
            $null = esentutl /y "$SourcePath" /vss /d "$dest" 2>&1
            if ((Test-Path -LiteralPath $dest) -and (Get-Item -LiteralPath $dest).Length -gt 0) {
                $result = @{ Success = $true; Truncated = $false }
                $method = "esentutl-vss"
                $errMsg = $null
            }
        } catch {
            $errMsg = $_.Exception.Message
        }
    }

    if ($result -and $result.Success) {
        $size = (Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue).Length
        Add-ManifestEntry -Artifact $ArtifactName -Source $SourcePath -Destination $dest.Substring($BaseFolder.Length + 1) `
            -Method $method -Status "collected" -Size $size -SHA256 (Get-FileHashSafe $dest) -Truncated $result.Truncated
        return $true
    } else {
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
        # File genuinely absent (on live volume and snapshot) -> not_found, not failed
        $status = if ($errMsg -match 'Could not find (a part of the path|file)') { "not_found" } else { "failed" }
        Add-ManifestEntry -Artifact $ArtifactName -Source $SourcePath -Destination $null `
            -Method $null -Status $status -Error $errMsg
        return $false
    }
}

function Copy-ArtifactGlob {
    # Collects files matching a wildcard path (optionally recursive) into the raw layout.
    param(
        [string]$PathGlob,
        [string]$ArtifactName,
        [switch]$Recurse,
        [int]$MaxFiles = 0
    )
    $files = @(Get-ChildItem -Path $PathGlob -File -Force -Recurse:$Recurse -ErrorAction SilentlyContinue)
    if ($MaxFiles -gt 0) { $files = $files | Select-Object -First $MaxFiles }
    $ok = 0
    foreach ($f in $files) {
        if (Copy-ArtifactFile -SourcePath $f.FullName -ArtifactName $ArtifactName) { $ok++ }
    }
    if ($files.Count -eq 0) {
        Add-ManifestEntry -Artifact $ArtifactName -Source $PathGlob -Destination $null -Method $null `
            -Status "not_found" -Error "No files matched"
    }
    return $ok
}

# -------------------------------------------------------
# Enable logs that are disabled by default before export
# -------------------------------------------------------
Write-Log "`n[*] Enabling logs that may be disabled by default..." "Cyan"

$LogsToEnable = @(
    "Microsoft-Windows-NTLM/Operational",
    "Microsoft-Windows-Kerberos/Operational",
    "Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational",
    "Microsoft-Windows-LSA/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin",
    "Microsoft-Windows-TerminalServices-ClientActiveXCore/Microsoft-Windows-TerminalServices-RDPClient/Operational",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin",
    "Microsoft-Windows-TerminalServices-Gateway/Operational",
    "Microsoft-Windows-TerminalServices-Gateway/Admin",
    "Microsoft-Windows-SMBClient/Security",
    "Microsoft-Windows-SMBServer/Security",
    "Microsoft-Windows-SMBServer/Admin",
    "Microsoft-Windows-CAPI2/Operational",
    "Microsoft-Windows-Security-Mitigations/KernelMode",
    "Microsoft-Windows-Security-Mitigations/UserMode",
    "Microsoft-Windows-TCPIP/Operational",
    "Microsoft-Windows-Kernel-General/Operational",
    "Microsoft-Windows-Kernel-Boot/Operational",
    "Microsoft-Windows-User Account Control/Operational",
    "Microsoft-Windows-TaskScheduler/Admin",
    "Microsoft-Windows-PowerShell/Admin",
    "Microsoft-Windows-PrintService/Admin",
    "Microsoft-Windows-Windows Firewall With Advanced Security/FirewallDiagnostics",
    "Microsoft-Windows-AppLocker/Packaged app-Deployment",
    "Microsoft-Windows-AppLocker/Packaged app-Execution",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "Microsoft-Windows-DeviceSetupManager/Admin",
    "Microsoft-Windows-DeviceSetupManager/Operational",
    "Microsoft-Windows-BitLocker/BitLocker Management",
    "Microsoft-Windows-BitLocker-DrivePreparationTool/Operational",
    "Microsoft-Windows-Security-SPP/Operational"
)

if (-not $SkipEventLogs) {
    foreach ($log in $LogsToEnable) {
        try {
            $logObj = Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
            if ($logObj -and -not $logObj.IsEnabled) {
                wevtutil sl "$log" /e:true 2>$null
                Write-Log "  [+] Enabled: $log" "Green"
            }
        } catch {
            Write-Log "  [-] Could not enable: $log" "DarkGray"
        }
    }
}

# -------------------------------------------------------
# Event logs to collect
# -------------------------------------------------------
$LogsToCollect = @(

    # Core Windows Logs
    "Security"
    "System"
    "Application"

    # RDP - Full Coverage
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin"
    "Microsoft-Windows-TerminalServices-ClientActiveXCore/Microsoft-Windows-TerminalServices-RDPClient/Operational"
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin"
    "Microsoft-Windows-TerminalServices-Gateway/Operational"
    "Microsoft-Windows-TerminalServices-Gateway/Admin"

    # PowerShell - Execution & Logging
    "Microsoft-Windows-PowerShell/Operational"
    "Microsoft-Windows-PowerShell/Admin"
    "Windows PowerShell"

    # Process & Execution
    "Microsoft-Windows-Sysmon/Operational"
    "Microsoft-Windows-TaskScheduler/Operational"
    "Microsoft-Windows-TaskScheduler/Admin"
    "Microsoft-Windows-Shell-Core/Operational"
    "Microsoft-Windows-Application-Experience/Program-Inventory"
    "Microsoft-Windows-Application-Experience/Program-Telemetry"

    # Lateral Movement
    "Microsoft-Windows-WinRM/Operational"
    "Microsoft-Windows-WMI-Activity/Operational"
    "Microsoft-Windows-SMBClient/Connectivity"
    "Microsoft-Windows-SMBClient/Security"
    "Microsoft-Windows-SMBServer/Operational"
    "Microsoft-Windows-SMBServer/Security"
    "Microsoft-Windows-SMBServer/Admin"

    # Authentication & Credentials
    "Microsoft-Windows-Kerberos/Operational"
    "Microsoft-Windows-Kerberos-Key-Distribution-Center/Operational"
    "Microsoft-Windows-NTLM/Operational"
    "Microsoft-Windows-LSA/Operational"
    "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController"
    "Microsoft-Windows-Biometrics/Operational"

    # Network & Firewall
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
    "Microsoft-Windows-Windows Firewall With Advanced Security/FirewallDiagnostics"
    "Microsoft-Windows-DNS-Client/Operational"
    "Microsoft-Windows-TCPIP/Operational"

    # Persistence
    "Microsoft-Windows-Bits-Client/Operational"
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
    "Microsoft-Windows-DeviceSetupManager/Admin"
    "Microsoft-Windows-DeviceSetupManager/Operational"

    # Defense Evasion
    "Microsoft-Windows-Windows Defender/Operational"
    "Microsoft-Windows-Windows Defender/WHC"
    "Microsoft-Windows-CodeIntegrity/Operational"
    "Microsoft-Windows-Security-Mitigations/KernelMode"
    "Microsoft-Windows-Security-Mitigations/UserMode"
    "Microsoft-Windows-CAPI2/Operational"

    # Privilege Escalation
    "Microsoft-Windows-User Account Control/Operational"
    "Microsoft-Windows-Security-SPP/Operational"

    # AppLocker / Application Control
    "Microsoft-Windows-AppLocker/EXE and DLL"
    "Microsoft-Windows-AppLocker/MSI and Script"
    "Microsoft-Windows-AppLocker/Packaged app-Deployment"
    "Microsoft-Windows-AppLocker/Packaged app-Execution"

    # Data Protection & Encryption
    "Microsoft-Windows-BitLocker/BitLocker Management"
    "Microsoft-Windows-BitLocker-DrivePreparationTool/Operational"

    # Print
    "Microsoft-Windows-PrintService/Operational"
    "Microsoft-Windows-PrintService/Admin"

    # System Integrity
    "Microsoft-Windows-Kernel-General/Operational"
    "Microsoft-Windows-Kernel-Boot/Operational"
    "Microsoft-Windows-Kernel-PnP/Device Management"
)

function Export-LogSafely {
    param([string]$LogName, [string]$OutputPath)
    try {
        $sanitizedLogName = $LogName.Replace('/', '%4')   # EvtxECmd-friendly naming
        $outputFile = Join-Path $OutputPath "$sanitizedLogName.evtx"
        wevtutil epl "$LogName" "$outputFile" 2>$null
        if (Test-Path -LiteralPath $outputFile) {
            Write-Log "  [+] Exported $LogName" "Green"
            Add-ManifestEntry -Artifact "EventLog" -Source $LogName -Destination $outputFile.Substring($BaseFolder.Length + 1) `
                -Method "wevtutil" -Status "collected" -Size (Get-Item -LiteralPath $outputFile).Length -SHA256 (Get-FileHashSafe $outputFile)
        } else {
            Write-Log "  [-] Failed: $LogName (log may not exist)" "DarkGray"
            Add-ManifestEntry -Artifact "EventLog" -Source $LogName -Destination $null -Method "wevtutil" `
                -Status "failed" -Error "File not created - log may not exist or access denied"
        }
    } catch {
        Write-Log "  [!] Error exporting $LogName : $_" "Red"
        Add-ManifestEntry -Artifact "EventLog" -Source $LogName -Destination $null -Method "wevtutil" `
            -Status "failed" -Error $_.Exception.Message
    }
}

if (-not $SkipEventLogs) {
    Write-Log "`n[*] Exporting event logs ($($LogsToCollect.Count))..." "Cyan"
    foreach ($Log in $LogsToCollect) { Export-LogSafely -LogName $Log -OutputPath $LogFolder }
}

# -------------------------------------------------------
# RAW FORENSIC ARTIFACTS (Velociraptor/KAPE-style)
# Preserved under <out>\C\ in original layout for EZ tools
# -------------------------------------------------------
if (-not $SkipRawArtifacts) {

    Write-Log "`n[*] Collecting raw forensic artifacts..." "Cyan"

    # --- Prefetch (-> PECmd) ---
    Write-Log "[>] Prefetch (-> PECmd)" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\Windows\Prefetch\*.pf" -ArtifactName "Prefetch" | Out-Null

    # --- Amcache (-> AmcacheParser) ---
    Write-Log "[>] Amcache (-> AmcacheParser)" "Yellow"
    foreach ($f in @("C:\Windows\appcompat\Programs\Amcache.hve",
                     "C:\Windows\appcompat\Programs\Amcache.hve.LOG1",
                     "C:\Windows\appcompat\Programs\Amcache.hve.LOG2")) {
        Copy-ArtifactFile -SourcePath $f -ArtifactName "Amcache" | Out-Null
    }

    # --- System registry hives (-> RECmd / AppCompatCacheParser[SYSTEM=Shimcache]) ---
    Write-Log "[>] System registry hives (-> RECmd / AppCompatCacheParser)" "Yellow"
    foreach ($hive in @("SAM","SECURITY","SOFTWARE","SYSTEM","DEFAULT")) {
        foreach ($suffix in @("", ".LOG1", ".LOG2")) {
            Copy-ArtifactFile -SourcePath "C:\Windows\System32\config\$hive$suffix" -ArtifactName "RegistryHive-$hive" | Out-Null
        }
    }

    # --- NTFS metadata: $MFT, $LogFile, $UsnJrnl:$J, $Secure:$SDS, $Boot (-> MFTECmd) ---
    # NTFS metafiles cannot be opened via CreateFile even elevated w/ SeBackupPrivilege,
    # so they are parsed straight out of the filesystem structures on the VSS snapshot
    # (or live volume as fallback), Velociraptor/KAPE style.
    Write-Log "[>] NTFS metadata: `$MFT / `$LogFile / `$UsnJrnl (-> MFTECmd)" "Yellow"
    $ntfsDone = $false
    if ($IsAdmin) {
        $ntfsDev = Get-ShadowDevice
        $ntfsMethod = "ntfs-raw-vss"
        if (-not $ntfsDev) { $ntfsDev = '\\.\C:'; $ntfsMethod = "ntfs-raw-live" }
        $reader = $null
        try {
            $reader = New-Object NtfsRawReader($ntfsDev)
            # Well-known MFT records: 0=$MFT 2=$LogFile 7=$Boot 9=$Secure 11=$Extend
            $ntfsTargets = @(
                @{ Rec = [uint64]0; Stream = '';     Name = 'NTFS-$MFT';         Src = 'C:\$MFT';         Rel = '$MFT';                   Skip = $false },
                @{ Rec = [uint64]2; Stream = '';     Name = 'NTFS-$LogFile';     Src = 'C:\$LogFile';     Rel = '$LogFile';               Skip = $false },
                @{ Rec = [uint64]7; Stream = '';     Name = 'NTFS-$Boot';        Src = 'C:\$Boot';        Rel = '$Boot';                  Skip = $false },
                @{ Rec = [uint64]9; Stream = '$SDS'; Name = 'NTFS-$Secure-$SDS'; Src = 'C:\$Secure:$SDS'; Rel = '$Secure_$SDS';           Skip = $false }
            )
            $usnRec = $reader.FindRecordByName([uint64]11, '$UsnJrnl')
            if ($usnRec -gt 0) {
                # $J sparse regions are skipped (only real journal data is written) - MFTECmd handles this fine
                $ntfsTargets += @{ Rec = $usnRec; Stream = '$J';   Name = 'NTFS-$UsnJrnl-$J';   Src = 'C:\$Extend\$UsnJrnl:$J';   Rel = '$Extend\$UsnJrnl_$J';   Skip = $true }
                $ntfsTargets += @{ Rec = $usnRec; Stream = '$Max'; Name = 'NTFS-$UsnJrnl-$Max'; Src = 'C:\$Extend\$UsnJrnl:$Max'; Rel = '$Extend\$UsnJrnl_$Max'; Skip = $false }
            } else {
                Add-ManifestEntry -Artifact 'NTFS-$UsnJrnl-$J' -Source 'C:\$Extend\$UsnJrnl:$J' -Destination $null -Method $null -Status "not_found" -Error "USN journal record not found in MFT"
            }
            foreach ($t in $ntfsTargets) {
                $dest = Join-Path $Script:RawRoot $t.Rel
                try {
                    $written = $reader.ExtractToFile($t.Rec, $t.Stream, $dest, $t.Skip)
                    Add-ManifestEntry -Artifact $t.Name -Source $t.Src -Destination $dest.Substring($BaseFolder.Length + 1) `
                        -Method $ntfsMethod -Status "collected" -Size $written -SHA256 (Get-FileHashSafe $dest) -Truncated $t.Skip
                } catch {
                    Add-ManifestEntry -Artifact $t.Name -Source $t.Src -Destination $null -Method $null -Status "failed" -Error $_.Exception.Message
                }
            }
            $ntfsDone = $true
        } catch {
            Write-Log "  [-] Raw NTFS parser failed ($($_.Exception.Message)) - falling back to stream copy" "DarkYellow"
        } finally {
            if ($reader) { $reader.Dispose() }
        }
    }
    if (-not $ntfsDone) {
        Copy-ArtifactFile -SourcePath 'C:\$MFT' -ArtifactName 'NTFS-$MFT' | Out-Null
        Copy-ArtifactFile -SourcePath 'C:\$LogFile' -ArtifactName 'NTFS-$LogFile' | Out-Null
        Copy-ArtifactFile -SourcePath 'C:\$Extend\$UsnJrnl:$J' -ArtifactName 'NTFS-$UsnJrnl-$J' -MaxTailBytes $MaxUsnJrnlBytes | Out-Null
        Copy-ArtifactFile -SourcePath 'C:\$Extend\$UsnJrnl:$Max' -ArtifactName 'NTFS-$UsnJrnl-$Max' | Out-Null
        Copy-ArtifactFile -SourcePath 'C:\$Secure:$SDS' -ArtifactName 'NTFS-$Secure-$SDS' | Out-Null
        Copy-ArtifactFile -SourcePath 'C:\$Boot' -ArtifactName 'NTFS-$Boot' | Out-Null
    }

    # --- SRUM (-> SrumECmd; needs SOFTWARE hive, collected above) ---
    Write-Log "[>] SRUM (-> SrumECmd)" "Yellow"
    Copy-ArtifactFile -SourcePath "C:\Windows\System32\sru\SRUDB.dat" -ArtifactName "SRUM" | Out-Null

    # --- Scheduled Task XMLs (raw) ---
    Write-Log "[>] Scheduled Task XML definitions" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\Windows\System32\Tasks\*" -ArtifactName "ScheduledTaskXML" -Recurse | Out-Null

    # --- BITS job database (-> BitsParser) ---
    Write-Log "[>] BITS job database" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\Microsoft\Network\Downloader\qmgr*" -ArtifactName "BITS-qmgr" | Out-Null

    # --- setupapi logs (USB / device install history) ---
    Write-Log "[>] setupapi device install logs" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\Windows\INF\setupapi*.log" -ArtifactName "SetupAPI" | Out-Null

    # --- Defender detection history + support logs ---
    Write-Log "[>] Defender detection history & support logs" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\*" -ArtifactName "DefenderDetectionHistory" -Recurse | Out-Null
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\Microsoft\Windows Defender\Support\*.log" -ArtifactName "DefenderSupportLogs" | Out-Null

    # --- WER reports (exploit/crash evidence) ---
    Write-Log "[>] WER reports" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\Microsoft\Windows\WER\ReportQueue\*" -ArtifactName "WER-ReportQueue" -Recurse -MaxFiles 500 | Out-Null
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\Microsoft\Windows\WER\ReportArchive\*" -ArtifactName "WER-ReportArchive" -Recurse -MaxFiles 500 | Out-Null

    # --- Recycle Bin metadata (-> RBCmd) ---
    Write-Log "[>] Recycle Bin `$I metadata (-> RBCmd)" "Yellow"
    Copy-ArtifactGlob -PathGlob 'C:\$Recycle.Bin\*\$I*' -ArtifactName "RecycleBin-I" | Out-Null

    # --- PowerShell transcript output directories (common defaults) ---
    Write-Log "[>] PowerShell transcripts" "Yellow"
    Copy-ArtifactGlob -PathGlob "C:\ProgramData\PSTranscripts\*" -ArtifactName "PSTranscripts" -Recurse | Out-Null
    Copy-ArtifactGlob -PathGlob "C:\Transcripts\*" -ArtifactName "PSTranscripts" -Recurse | Out-Null

    # --- Group Policy result (privilege / policy context) ---
    # (text-based; collected in LiveResponse section below)

    # --- Per-user artifacts ---
    Write-Log "[>] Per-user artifacts..." "Yellow"
    $UserDirs = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @("All Users","Default User","Public") }

    foreach ($u in $UserDirs) {
        $up = $u.FullName
        $un = $u.Name
        Write-Log "  [>] User: $un" "Yellow"

        # NTUSER.DAT + logs (-> RECmd: UserAssist, RunMRU, TypedPaths, WordWheelQuery...)
        foreach ($suffix in @("", ".LOG1", ".LOG2")) {
            Copy-ArtifactFile -SourcePath "$up\NTUSER.DAT$suffix" -ArtifactName "NTUSER-$un" | Out-Null
        }

        # UsrClass.dat + logs (-> SBECmd: Shellbags)
        foreach ($suffix in @("", ".LOG1", ".LOG2")) {
            Copy-ArtifactFile -SourcePath "$up\AppData\Local\Microsoft\Windows\UsrClass.dat$suffix" -ArtifactName "UsrClass-$un" | Out-Null
        }

        # Jump Lists (-> JLECmd)
        Copy-ArtifactGlob -PathGlob "$up\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*" -ArtifactName "JumpLists-Auto-$un" | Out-Null
        Copy-ArtifactGlob -PathGlob "$up\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*" -ArtifactName "JumpLists-Custom-$un" | Out-Null

        # LNK files (-> LECmd)
        Copy-ArtifactGlob -PathGlob "$up\AppData\Roaming\Microsoft\Windows\Recent\*.lnk" -ArtifactName "LNK-$un" | Out-Null
        Copy-ArtifactGlob -PathGlob "$up\Desktop\*.lnk" -ArtifactName "LNK-Desktop-$un" | Out-Null

        # Windows Timeline (-> WxTCmd)
        Copy-ArtifactGlob -PathGlob "$up\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db*" -ArtifactName "ActivitiesCache-$un" | Out-Null

        # PSReadLine console history
        Copy-ArtifactFile -SourcePath "$up\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -ArtifactName "PSReadLine-$un" | Out-Null

        # RDP bitmap cache (-> BMC-Tools)
        Copy-ArtifactGlob -PathGlob "$up\AppData\Local\Microsoft\Terminal Server Client\Cache\*" -ArtifactName "RDPBitmapCache-$un" | Out-Null

        # Browser history (-> SQLECmd)
        Copy-ArtifactGlob -PathGlob "$up\AppData\Local\Google\Chrome\User Data\*\History" -ArtifactName "ChromeHistory-$un" | Out-Null
        Copy-ArtifactGlob -PathGlob "$up\AppData\Local\Microsoft\Edge\User Data\*\History" -ArtifactName "EdgeHistory-$un" | Out-Null
        Copy-ArtifactGlob -PathGlob "$up\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite" -ArtifactName "FirefoxPlaces-$un" | Out-Null
        Copy-ArtifactGlob -PathGlob "$up\AppData\Local\Google\Chrome\User Data\*\Web Data" -ArtifactName "ChromeWebData-$un" | Out-Null
    }
}

# -------------------------------------------------------
# LIVE RESPONSE (volatile data) - CSV/JSON for machine parsing
# -------------------------------------------------------
Write-Log "`n[*] Collecting live response data (CSV/JSON)..." "Cyan"

function Export-Live {
    param([string]$Name, [scriptblock]$Collector, [string]$Format = "csv")
    $outFile = Join-Path $LiveFolder "$Name.$Format"
    try {
        Write-Log "  [>] $Name" "Yellow"
        $data = & $Collector
        if ($null -ne $data) {
            if ($Format -eq "csv") {
                $data | Export-Csv -Path $outFile -NoTypeInformation -Encoding utf8
            } elseif ($Format -eq "json") {
                $data | ConvertTo-Json -Depth 6 | Out-File $outFile -Encoding utf8
            } else {
                $data | Out-File $outFile -Encoding utf8
            }
        }
        if (Test-Path -LiteralPath $outFile) {
            Add-ManifestEntry -Artifact "LiveResponse-$Name" -Source "live" -Destination $outFile.Substring($BaseFolder.Length + 1) `
                -Method "powershell" -Status "collected" -Size (Get-Item -LiteralPath $outFile).Length -SHA256 (Get-FileHashSafe $outFile)
        } else {
            Add-ManifestEntry -Artifact "LiveResponse-$Name" -Source "live" -Destination $null -Method "powershell" `
                -Status "failed" -Error "No output produced"
        }
    } catch {
        Write-Log "  [!] $Name failed: $_" "Red"
        Add-ManifestEntry -Artifact "LiveResponse-$Name" -Source "live" -Destination $null -Method "powershell" `
            -Status "failed" -Error $_.Exception.Message
    }
}

Export-Live -Name "SystemInfo" -Format "txt" -Collector { systeminfo 2>$null }

Export-Live -Name "NetworkConfig" -Format "json" -Collector {
    [PSCustomObject]@{
        IpConfig  = (ipconfig /all) -join "`n"
        Adapters  = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed)
        IPs       = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, IPAddress, PrefixLength, AddressFamily)
        DNSCache  = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Name, Type, Status, TTL, Data)
        ARP       = @(Get-NetNeighbor -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State)
        Routes    = @(Get-NetRoute -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric)
    }
}

Export-Live -Name "Processes" -Collector {
    $wmiProcs = @{}
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $wmiProcs[$_.ProcessId] = $_ }
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $path = $null; try { $path = $_.Path } catch {}
        $wmi = $wmiProcs[[uint32]$_.Id]
        [PSCustomObject]@{
            Id          = $_.Id
            Name        = $_.Name
            Path        = $path
            Company     = $(try { $_.Company } catch {})
            CommandLine = $wmi.CommandLine
            CPU         = $_.CPU
            WorkingSet  = $_.WorkingSet
            StartTime   = $(try { $_.StartTime.ToString("o") } catch {})
            ParentId    = $wmi.ParentProcessId
            SHA256      = Get-FileHashSafe -Path $path
        }
    }
}

Export-Live -Name "ProcessNetworkMap" -Collector {
    Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            LocalAddress  = $_.LocalAddress
            LocalPort     = $_.LocalPort
            RemoteAddress = $_.RemoteAddress
            RemotePort    = $_.RemotePort
            State         = $_.State
            OwningProcess = $_.OwningProcess
            ProcessName   = $proc.Name
            ProcessPath   = $(try { $proc.Path } catch {})
        }
    }
}

Export-Live -Name "Netstat" -Format "txt" -Collector { netstat -ano 2>$null }

Export-Live -Name "Services" -Collector {
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, State, StartMode, StartName, PathName, Description
}

Export-Live -Name "ScheduledTasks" -Collector {
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                TaskName    = $_.TaskName
                TaskPath    = $_.TaskPath
                State       = [string]$_.State
                Author      = $_.Author
                UserId      = $_.Principal.UserId
                RunLevel    = [string]$_.Principal.RunLevel
                Actions     = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | "
                Triggers    = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join " | "
                LastRunTime = $(try { $info.LastRunTime.ToString("o") } catch {})
                NextRunTime = $(try { $info.NextRunTime.ToString("o") } catch {})
            }
        }
    } catch {
        schtasks /query /fo CSV /v 2>$null | ConvertFrom-Csv
    }
}

Export-Live -Name "StartupItems" -Collector {
    Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue |
        Select-Object Name, Command, Location, User
}

Export-Live -Name "LocalUsersGroups" -Format "json" -Collector {
    [PSCustomObject]@{
        Users  = @(Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, SID, LastLogon, PasswordLastSet, Description)
        Groups = @(Get-LocalGroup -ErrorAction SilentlyContinue | Select-Object Name, SID, Description)
        Admins = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Select-Object Name, SID, PrincipalSource, ObjectClass)
    }
}

Export-Live -Name "LoggedOnUsers" -Format "txt" -Collector { query user 2>$null }

Export-Live -Name "LogonEvents" -Collector {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; ID = 4624,4625,4634,4648,4672,4776 } -MaxEvents 20000 -ErrorAction Stop |
        ForEach-Object {
            $xml = [xml]$_.ToXml()
            $d = @{}
            foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated.ToString("o")
                EventID     = $_.Id
                User        = $d["TargetUserName"]
                Domain      = $d["TargetDomainName"]
                LogonType   = $d["LogonType"]
                SourceIP    = $d["IpAddress"]
                Workstation = $d["WorkstationName"]
                ProcessName = $d["ProcessName"]
            }
        }
    } catch {
        [PSCustomObject]@{
            TimeCreated = $null; EventID = $null; User = $null; Domain = $null
            LogonType = $null; SourceIP = $null; Workstation = $null
            ProcessName = "ERROR: Security log unavailable - $($_.Exception.Message)"
        }
    }
}

Export-Live -Name "DefenderStatus" -Format "json" -Collector {
    [PSCustomObject]@{
        Status     = $(try { Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled, AntispywareEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IoavProtectionEnabled, AntivirusSignatureLastUpdated, QuickScanStartTime } catch { $null })
        Preference = $(try { Get-MpPreference -ErrorAction Stop | Select-Object DisableRealtimeMonitoring, ExclusionPath, ExclusionProcess, ExclusionExtension, DisableBehaviorMonitoring, DisableScriptScanning } catch { $null })
        Threats    = @(try { Get-MpThreatDetection -ErrorAction Stop | Select-Object ThreatID, InitialDetectionTime, ProcessName, Resources } catch { @() })
    }
}

Export-Live -Name "NetworkShares" -Format "json" -Collector {
    [PSCustomObject]@{
        NetUse      = (net use 2>$null) -join "`n"
        SmbShares   = @(try { Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description } catch { @() })
        SmbSessions = @(try { Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens } catch { @() })
        SmbMappings = @(try { Get-SmbMapping -ErrorAction Stop | Select-Object LocalPath, RemotePath, Status } catch { @() })
    }
}

Export-Live -Name "FirewallRules" -Collector {
    $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Enabled, Direction, Action, Profile, Description)
    if ($rules.Count -gt 0) {
        $rules
    } else {
        # Fallback (e.g. non-elevated): parse netsh output
        [PSCustomObject]@{ Name = "netsh-fallback"; DisplayName = ((netsh advfirewall firewall show rule name=all 2>$null) -join "`n"); Enabled = $null; Direction = $null; Action = $null; Profile = $null; Description = "Get-NetFirewallRule returned no data; raw netsh output embedded in DisplayName" }
    }
}

Export-Live -Name "WMIPersistence" -Format "json" -Collector {
    [PSCustomObject]@{
        EventFilters     = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select-Object Name, Query, CreatorSID)
        Consumers        = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath)
        ScriptConsumers  = @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, ScriptingEngine, ScriptText)
        Bindings         = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Select-Object Filter, Consumer)
    }
}

Export-Live -Name "InstalledSoftware" -Collector {
    @(Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue) +
    @(Get-ItemProperty "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue) |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
        Sort-Object DisplayName
}

Export-Live -Name "RegistryRunKeys" -Format "json" -Collector {
    $RunKeys = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    )
    $out = @{}
    foreach ($key in $RunKeys) {
        $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if ($props) {
            $out[$key] = $props | Select-Object -Property * -ExcludeProperty PS*
        }
    }
    [PSCustomObject]$out
}

Export-Live -Name "RecentSensitiveFiles" -Collector {
    $SensitivePaths = @("$env:TEMP", "$env:APPDATA", "C:\Windows\Temp", "C:\Users\Public", "C:\PerfLogs")
    foreach ($p in ($SensitivePaths | Select-Object -Unique)) {
        if (Test-Path $p) {
            Get-ChildItem $p -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } |
                Select-Object FullName, LastWriteTime, CreationTime, Length
        }
    }
}

Export-Live -Name "DriverList" -Collector {
    Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, State, StartMode, PathName
}

Export-Live -Name "TimezoneInfo" -Format "json" -Collector {
    $tz = Get-TimeZone
    [PSCustomObject]@{
        TimeZoneId      = $tz.Id
        DisplayName     = $tz.DisplayName
        BaseUtcOffset   = $tz.BaseUtcOffset.ToString()
        LocalTime       = (Get-Date -Format o)
        UtcTime         = (Get-Date).ToUniversalTime().ToString("o")
        OSVersion       = [Environment]::OSVersion.VersionString
        Build           = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue).DisplayVersion
    }
}

# -------------------------------------------------------
# Manifest + collection summary
# -------------------------------------------------------
Write-Log "`n[*] Writing manifest.json..." "Cyan"

$collected = @($Script:Manifest | Where-Object Status -eq "collected")
$failed    = @($Script:Manifest | Where-Object Status -eq "failed")
$notFound  = @($Script:Manifest | Where-Object Status -eq "not_found")

$ManifestDoc = [PSCustomObject]@{
    Collector       = "HarkinsCollector"
    Version         = "3.0"
    Hostname        = $ComputerName
    CollectedBy     = $env:USERNAME
    Elevated        = $IsAdmin
    CollectionStart = $CollectionStart.ToString("o")
    CollectionEnd   = (Get-Date -Format o)
    TimeZone        = (Get-TimeZone).Id
    UtcOffset       = (Get-TimeZone).BaseUtcOffset.ToString()
    OSVersion       = [Environment]::OSVersion.VersionString
    Stats           = [PSCustomObject]@{
        Collected = $collected.Count
        Failed    = $failed.Count
        NotFound  = $notFound.Count
    }
    EZToolMap       = [PSCustomObject]@{
        "EventLogs\*.evtx"                                     = "EvtxECmd"
        "C\Windows\Prefetch\*.pf"                              = "PECmd"
        "C\Windows\appcompat\Programs\Amcache.hve"             = "AmcacheParser"
        "C\Windows\System32\config\SYSTEM"                     = "AppCompatCacheParser (Shimcache), RECmd"
        "C\Windows\System32\config\{SAM,SECURITY,SOFTWARE,DEFAULT}" = "RECmd"
        "C\Users\*\NTUSER.DAT"                                 = "RECmd"
        "C\Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat" = "SBECmd (Shellbags), RECmd"
        "C\`$MFT, C\`$LogFile, C\`$Extend\`$UsnJrnl_`$J"       = "MFTECmd"
        "C\Windows\System32\sru\SRUDB.dat"                     = "SrumECmd"
        "C\Users\*\...\AutomaticDestinations"                  = "JLECmd"
        "C\Users\*\...\Recent\*.lnk"                           = "LECmd"
        "C\Users\*\...\ActivitiesCache.db"                     = "WxTCmd"
        "C\`$Recycle.Bin\*\`$I*"                               = "RBCmd"
        "C\Users\*\...\Chrome|Edge History, places.sqlite"     = "SQLECmd"
        "C\Users\*\...\Terminal Server Client\Cache"           = "BMC-Tools"
        "C\ProgramData\Microsoft\Network\Downloader\qmgr.db"   = "BitsParser"
    }
    Artifacts       = $Script:Manifest
}

$ManifestPath = Join-Path $BaseFolder "manifest.json"
$ManifestDoc | ConvertTo-Json -Depth 8 | Out-File $ManifestPath -Encoding utf8

$SummaryPath = Join-Path $BaseFolder "CollectionSummary.txt"
@"
Harkins Collector v3.0 - Collection Summary
===========================================
Computer Name   : $ComputerName
Collected By    : $env:USERNAME
Elevated        : $IsAdmin
Collection Date : $(Get-Date)
Collection Path : $BaseFolder
TimeZone        : $((Get-TimeZone).Id) (UTC$((Get-TimeZone).BaseUtcOffset))

Results: $($collected.Count) collected / $($failed.Count) failed / $($notFound.Count) not found

Layout:
  EventLogs\        EVTX exports                  -> EvtxECmd
  C\                Raw artifacts (original paths) -> PECmd, AmcacheParser, MFTECmd,
                    RECmd, SBECmd, SrumECmd, JLECmd, LECmd, WxTCmd, RBCmd, SQLECmd
  LiveResponse\     Volatile data (CSV/JSON)
  manifest.json     Full provenance: artifact -> source -> SHA256 -> method -> status
  CollectorLog.txt  Collector execution log

Failed artifacts (see manifest.json for details):
$(($failed | ForEach-Object { "  - $($_.Artifact): $($_.Source)" } | Select-Object -First 50) -join "`n")
"@ | Out-File $SummaryPath -Encoding utf8

# -------------------------------------------------------
# Remove VSS snapshot
# -------------------------------------------------------
Remove-ShadowSnapshot

Write-Log "`n[+] Collection Complete!" "Green"
Write-Log "    Collected: $($collected.Count) | Failed: $($failed.Count) | Not found: $($notFound.Count)" "Cyan"
Write-Log "    Output: $BaseFolder" "Cyan"

# -------------------------------------------------------
# Compress (ZIP64-capable; handles >2GB files like $MFT)
# -------------------------------------------------------
if (-not $NoZip) {
    $ZipPath = Join-Path $OutputRoot "$FolderName.zip"
    Write-Log "`n[*] Compressing to $ZipPath ..." "Cyan"
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
        [System.IO.Compression.ZipFile]::CreateFromDirectory(
            $BaseFolder, $ZipPath,
            [System.IO.Compression.CompressionLevel]::Optimal, $false)

        if (Test-Path -LiteralPath $ZipPath) {
            $ZipSize = [math]::Round((Get-Item -LiteralPath $ZipPath).Length / 1MB, 2)
            Write-Host "[+] Compression complete: $ZipPath ($ZipSize MB)" -ForegroundColor Green
            Remove-Item -LiteralPath $BaseFolder -Recurse -Force
            Write-Host "[+] Uncompressed folder removed. Zip retained at $OutputRoot" -ForegroundColor Green
        } else {
            Write-Host "[-] Zip not found after compression - check manually at $ZipPath" -ForegroundColor Red
        }
    } catch {
        Write-Host "[-] Compression failed: $_" -ForegroundColor Red
        Write-Host "[!] Uncompressed collection still available at $BaseFolder" -ForegroundColor Yellow
    }
}