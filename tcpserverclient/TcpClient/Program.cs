using System;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

class Program
{
    static async Task Main(string[] args)
    {
        string serverIp = "127.0.0.1";
        int port = 9000;
        string passphrase = string.Empty;
        string messageToSend = string.Empty;

        // --- Parse command-line arguments ---
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--server" && i + 1 < args.Length) serverIp = args[++i];
            else if (args[i] == "--port" && i + 1 < args.Length) int.TryParse(args[++i], out port);
            else if (args[i] == "--pass" && i + 1 < args.Length) passphrase = args[++i];
            else if (args[i] == "--msg" && i + 1 < args.Length) messageToSend = args[++i];
        }

        if (string.IsNullOrWhiteSpace(passphrase))
        {
            Console.WriteLine("❌ Error: Missing --pass argument.");
            return;
        }

        if (string.IsNullOrWhiteSpace(messageToSend))
        {
            Console.WriteLine("❌ Error: Missing --msg argument.");
            return;
        }

        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(serverIp, port);
            Console.WriteLine($"✅ Connected to {serverIp}:{port}");

            var stream = tcp.GetStream();

            // --- Send encrypted message ---
            await SendEncryptedAsync(stream, messageToSend, passphrase);
            Console.WriteLine($"📤 Sent: {messageToSend}");

            // --- Receive and display responses ---
            while (true)
            {
                string response;
                try
                {
                    response = await ReceiveEncryptedAsync(stream, passphrase);
                }
                catch (IOException)
                {
                    Console.WriteLine("⚠️ Server closed connection.");
                    break;
                }

                if (string.IsNullOrWhiteSpace(response))
                    Console.WriteLine("⚠️ No data found (empty response).");
                else
                    Console.WriteLine($"📥 Received: {response}");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"❌ Error: {ex.Message}");
        }
    }

    // --- Encryption helpers ---
    static async Task SendEncryptedAsync(NetworkStream stream, string message, string passphrase)
    {
        using var aes = CreateAes(passphrase);
        aes.GenerateIV();
        var encryptor = aes.CreateEncryptor();

        byte[] plain = Encoding.UTF8.GetBytes(message);
        byte[] cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length);

        byte[] payload = new byte[aes.IV.Length + cipher.Length];
        Buffer.BlockCopy(aes.IV, 0, payload, 0, aes.IV.Length);
        Buffer.BlockCopy(cipher, 0, payload, aes.IV.Length, cipher.Length);

        byte[] lenBuf = BitConverter.GetBytes(payload.Length);
        await stream.WriteAsync(lenBuf);
        await stream.WriteAsync(payload);
    }

    static async Task<string> ReceiveEncryptedAsync(NetworkStream stream, string passphrase)
    {
        byte[] lenBuf = new byte[4];
        await ReadExactAsync(stream, lenBuf, 0, 4);
        int len = BitConverter.ToInt32(lenBuf, 0);

        byte[] payload = new byte[len];
        await ReadExactAsync(stream, payload, 0, len);

        byte[] iv = payload[..16];
        byte[] cipher = payload[16..];

        using var aes = CreateAes(passphrase, iv);
        var decryptor = aes.CreateDecryptor();
        byte[] plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
        return Encoding.UTF8.GetString(plain);
    }

    static Aes CreateAes(string passphrase, byte[]? iv = null)
    {
        using var sha = SHA256.Create();
        byte[] key = sha.ComputeHash(Encoding.UTF8.GetBytes(passphrase));
        var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv ?? new byte[16];
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        return aes;
    }

    static async Task ReadExactAsync(Stream s, byte[] buffer, int offset, int count)
    {
        int read = 0;
        while (read < count)
        {
            int n = await s.ReadAsync(buffer.AsMemory(offset + read, count - read));
            if (n == 0) throw new IOException("Remote closed");
            read += n;
        }
    }
}