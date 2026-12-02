using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.IO;
using System.Text;

internal static class ClaudeNetworkProbe {
    static int CheckProxy(int port) {
        using(var client=new TcpClient(AddressFamily.InterNetwork)) {
            client.ReceiveTimeout=3000; client.SendTimeout=3000;
            client.Connect(IPAddress.Loopback,port);
            using(var stream=client.GetStream()) {
                byte[] request=Encoding.ASCII.GetBytes("CONNECT api.ipify.org:443 HTTP/1.1\r\nHost: api.ipify.org:443\r\n\r\n");
                stream.Write(request,0,request.Length);
                using(var reader=new StreamReader(stream,Encoding.ASCII)) {
                    var line=reader.ReadLine();
                    if(line==null || !(line.StartsWith("HTTP/1.1 200 ") || line.StartsWith("HTTP/1.0 200 "))) return 2;
                }
            }
        }
        Console.WriteLine("proxy-ok"); return 0;
    }
    // RFC 8489 Binding request. A connected UDP socket accepts only the chosen peer.
    static int Main(string[] args) {
        try {
            if(args.Length!=2) return 2;
            if(args[0]=="proxy") return CheckProxy(int.Parse(args[1]));
            var ip = IPAddress.Parse(args[0]);
            int port = int.Parse(args[1]);
            byte[] req = new byte[20] {0,1,0,0,0x21,0x12,0xa4,0x42,0,0,0,0,0,0,0,0,0,0,0,0};
            byte[] tid = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(tid);
            Array.Copy(tid,0,req,8,12);
            using (var sock = new Socket(ip.AddressFamily,SocketType.Dgram,ProtocolType.Udp)) {
                sock.ReceiveTimeout=2000; sock.SendTimeout=2000;
                sock.Connect(new IPEndPoint(ip,port));
                // Identify this socket in a kernel CLASSIFY_DROP record when UDP is silently dropped.
                Console.Error.WriteLine("source-port=" + ((IPEndPoint)sock.LocalEndPoint).Port);
                sock.Send(req);
                byte[] data = new byte[65535];
                int n=sock.Receive(data);
                if(n<20 || data[0]!=1 || data[1]!=1 || n!=20+data[2]*256+data[3]) return 2;
                for(int j=4;j<20;j++) if(data[j]!=req[j]) return 2;
                for(int j=20;j+4<=n;) {
                    int type=data[j]*256+data[j+1], size=data[j+2]*256+data[j+3];
                    int end=j+4+size;
                    if(end>n) return 2;
                    if((type==0x20 || type==1) && size>=8) {
                        int count=data[j+5]==1?4:data[j+5]==2?16:0;
                        if(count==0 || size!=count+4) return 2;
                        byte[] addr=new byte[count];
                        for(int k=0;k<count;k++) addr[k]=(byte)(data[j+8+k]^(type==0x20?req[4+k]:0));
                        Console.WriteLine(new IPAddress(addr)); return 0;
                    }
                    j+=4+((size+3)&~3);
                }
            }
        } catch(SocketException e) {
            if(e.SocketErrorCode==SocketError.AccessDenied) { Console.WriteLine("blocked"); return 0; }
        } catch(Exception) {}
        return 2; // Timeout, malformed response and missing network do not establish a block.
    }
}
