# Fixed .NET test peer. It knows the public destination and no proxy settings.
param([switch]$Combined)
$ErrorActionPreference = 'Stop'
$reader = [IO.BinaryReader]::new([Console]::OpenStandardInput())
$writer = [IO.BinaryWriter]::new([Console]::OpenStandardOutput())
$sha = [Security.Cryptography.SHA256]::Create()
$peer = [Net.IPEndPoint]::new([Net.IPAddress]::Parse('1.1.1.1'),80)
$clients = @([Net.Sockets.TcpClient]::new(), [Net.Sockets.TcpClient]::new())
try {
    foreach ($tcp in $clients) {
        $tcp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Any,0))
        $port = $tcp.Client.LocalEndPoint.Port
        $writer.Write([byte]($port -shr 8))
        $writer.Write([byte]($port -band 255))
    }
    if ($Combined) {
        $udp = [Net.Sockets.UdpClient]::new(0)
        $udp.Client.ReceiveTimeout = 2000
        $dns = [Net.IPEndPoint]::new([Net.IPAddress]::Parse('1.1.1.1'),53)
        $writer.Write([byte]($udp.Client.LocalEndPoint.Port -shr 8))
        $writer.Write([byte]($udp.Client.LocalEndPoint.Port -band 255))
    }
    $writer.Flush()
    $first = $true
    foreach ($tcp in $clients) {
        if ($first -or $Combined) {
            $writer.Flush()
            if ($reader.ReadByte() -ne 1) {throw 'Expected start signal'}
            $first = $false
        }
        $port = $tcp.Client.LocalEndPoint.Port
        $status = 2
        $hash = [byte[]]::new(32)
        try {
            $connect = $tcp.ConnectAsync($peer.Address,$peer.Port)
            if ($Combined) {
                [byte[]]$query = @(($port -shr 8), ($port -band 255), 1,0,0,1,0,0,0,0,0,0,
                    7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
                [void]$udp.Send($query,$query.Length,$dns)
            }
            if (-not $connect.Wait(9500)) {throw 'Connection timed out'}
            $tcp.ReceiveTimeout = 5000
            $tcp.SendTimeout = 5000
            $io = $tcp.GetStream()
            $crlf = [Environment]::NewLine
            $text = @('HEAD / HTTP/1.1', 'Host: 1.1.1.1', ('User-Agent: easyproxy-test/' + $port), 'Connection: close', '', '') -join $crlf
            $query = [Text.Encoding]::ASCII.GetBytes($text)
            $io.Write($query,0,$query.Length)
            $reply = [byte[]]::new(16384)
            $n = 0
            do {
                $read = $io.Read($reply,$n,$reply.Length-$n)
                if ($read -eq 0) {break}
                $n += $read
                $header = [Text.Encoding]::ASCII.GetString($reply,0,$n)
                $end = $header.IndexOf($crlf+$crlf)
            } while ($end -lt 0 -and $n -lt $reply.Length)
            if ($end -ge 0 -and $header -match '^HTTP/1\.[01] [23]\d\d ' -and $tcp.Client.RemoteEndPoint.Equals($peer)) {
                $hash = $sha.ComputeHash($reply,0,($end+4))
                $status = 1
            }
        } catch {
            if ($_.Exception.GetBaseException() -is [Net.Sockets.SocketException]) { $status = 0 }
        } finally {
            $tcp.Dispose()
        }
        $writer.Write([byte]$status)
        $writer.Write($hash)
        if ($Combined) {
            $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $status = 2
            $hash = [byte[]]::new(32)
            try {
                $reply = $udp.Receive([ref]$from)
                if ($from.Equals($dns) -and $reply.Length -gt 29 -and
                    $reply[0] -eq ($port -shr 8) -and $reply[1] -eq ($port -band 255) -and
                    ($reply[2] -band 128) -eq 128 -and ($reply[3] -band 15) -eq 0 -and $reply[7] -gt 0) {
                    $status = 1
                }
                $hash = $sha.ComputeHash($reply)
            } catch {
                $err = $_.Exception.GetBaseException()
                if ($err -is [Net.Sockets.SocketException] -and $err.SocketErrorCode -eq [Net.Sockets.SocketError]::TimedOut) {
                    $status = 0
                } else {throw}
            }
            $writer.Write([byte]$status)
            $writer.Write($hash)
        }
    }
    $writer.Flush()
} finally {
    if ($Combined) { $udp.Dispose() }
    foreach ($tcp in $clients) { $tcp.Dispose() }
    $sha.Dispose()
}
