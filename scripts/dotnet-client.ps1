# Embedded into split-test at build time. Plain .NET sockets, no proxy API.
$ErrorActionPreference = 'Stop'
$reader = [IO.BinaryReader]::new([Console]::OpenStandardInput())
$writer = [IO.BinaryWriter]::new([Console]::OpenStandardOutput())
$sha = [Security.Cryptography.SHA256]::Create()
$sockets = @([Net.Sockets.UdpClient]::new(0), [Net.Sockets.UdpClient]::new(0))
try {
    foreach ($socket in $sockets) {
        $socket.Client.ReceiveTimeout = 4000
        $port = $socket.Client.LocalEndPoint.Port
        $writer.Write([byte]($port -shr 8))
        $writer.Write([byte]($port -band 255))
    }
    $writer.Flush()
    $dns = [Net.IPEndPoint]::new([Net.IPAddress]::Parse('1.1.1.1'), 53)
    $stun = [Net.IPEndPoint]::new([Net.IPAddress]::new($reader.ReadBytes(4)), 3478)
    for ($i = 0; $i -lt 5; $i++) {
        $socket = $sockets[[int]($i -ge 2)]
        if ($i -lt 3) {
            $peer = $dns
            $id = ($socket.Client.LocalEndPoint.Port + $i) -band 65535
            [byte[]]$query = @(($id -shr 8), ($id -band 255), 1,0,0,1,0,0,0,0,0,0,
                7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
        } else {
            $peer = $stun
            [byte[]]$query = @(0,1,0,0,33,18,164,66) + [Guid]::NewGuid().ToByteArray()[0..11]
        }
        if ($i -eq 0) { $socket.Connect($peer) }
        if ($i -lt 2) {
            [void]$socket.Send($query, $query.Length)
        } else {
            [void]$socket.Send($query, $query.Length, $peer)
        }
        $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $reply = $socket.Receive([ref]$from)
        $ok = $peer.Equals($from)
        if ($i -lt 3) {
            $ok = $ok -and $reply.Length -gt $query.Length -and $reply[0] -eq $query[0] -and
                $reply[1] -eq $query[1] -and ($reply[2] -band 128) -eq 128 -and
                ($reply[3] -band 15) -eq 0 -and $reply[7] -gt 0
        } else {
            $ok = $ok -and $reply.Length -ge 20 -and $reply[0] -eq 1 -and $reply[1] -eq 1 -and
                ($reply[4..19] -join ',') -eq ($query[4..19] -join ',')
        }
        $writer.Write([byte]$ok)
        $writer.Write($sha.ComputeHash($query))
        $writer.Write($sha.ComputeHash($reply))
    }
    $writer.Flush()
    [Threading.Thread]::Sleep(150)
} finally {
    foreach ($socket in $sockets) { $socket.Dispose() }
    $sha.Dispose()
}
