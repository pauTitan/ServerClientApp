using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

class Program
{
    static Dictionary<string, Dictionary<string, int>> collection = new();

    static async Task Main(string[] args)
    {
        string ip = "0.0.0.0";
        int port = 9000;
        string passphrase = "ServerClient";

        // Optional command-line arguments
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--port" && i + 1 < args.Length) int.TryParse(args[++i], out port);
            else if (args[i] == "--ip" && i + 1 < args.Length) ip = args[++i];
            else if (args[i] == "--pass" && i + 1 < args.Length) passphrase = args[++i];
        }

        LoadCollection();

        // Start TCP server
        var listener = new TcpListener(IPAddress.Parse(ip), port);
        listener.Start();
        Console.WriteLine($"✅ Server listening on {ip}:{port}");

        while (true)
        {
            TcpClient client = await listener.AcceptTcpClientAsync();
            Console.WriteLine($"🔗 Client connected: {client.Client.RemoteEndPoint}");
            _ = HandleClientAsync(client, passphrase); // Handle in background
        }
    }

    static void LoadCollection()
    {
        string json = @"{
          ""SetA"": [{""One"": 1, ""Two"": 2}],
          ""SetB"": [{""Three"": 3, ""Four"": 4}],
          ""SetC"": [{""Five"": 5, ""Six"": 6}],
          ""SetD"": [{""Seven"": 7, ""Eight"": 8}],
          ""SetE"": [{""Nine"": 9, ""Ten"": 10}]
        }";

        // Parse the JSON into a nested dictionary
        using var doc = JsonDocument.Parse(json);
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            var inner = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in prop.Value.EnumerateArray())
            {
                foreach (var kv in item.EnumerateObject())
                    inner[kv.Name] = kv.Value.GetInt32();
            }
            collection[prop.Name] = inner;
        }
    }

    static async Task HandleClientAsync(TcpClient tcpClient, string passphrase)
    {
        using var client = tcpClient;
        var stream = client.GetStream();

        try
        {
            string request = await ReceiveEncryptedAsync(stream, passphrase);
            Console.WriteLine($"📥 Request: {request}");

            // Expected format: SetName-SubKey  (e.g., "SetA-One")
            var parts = request.Split('-', 2);
            if (parts.Length != 2)
            {
                await SendEncryptedAsync(stream, "EMPTY", passphrase);
                return;
            }

            string setName = parts[0].Trim();
            string keyName = parts[1].Trim();

            if (collection.TryGetValue(setName, out var subset) && subset.TryGetValue(keyName, out int n))
            {
                Console.WriteLine($"✅ Found {setName}->{keyName} = {n}. Sending time {n} times.");
                for (int i = 0; i < n; i++)
                {
                    string now = DateTime.Now.ToString("dd-MM-yyyy HH:mm:ss");
                    await SendEncryptedAsync(stream, now, passphrase);
                    await Task.Delay(1000);
                }
            }
            else
            {
                Console.WriteLine($"❌ Not found: {setName}->{keyName}. Sending EMPTY.");
                await SendEncryptedAsync(stream, "EMPTY", passphrase);
            }
        }
        catch
        {
            Console.WriteLine("⚠️ Client disconnected or error occurred.");
        }
        finally
        {
            Console.WriteLine("🔒 Closing client connection.\n");
        }
    }

    // --- Encryption Helpers ---
    static async Task<string> ReceiveEncryptedAsync(NetworkStream stream, string passphrase)
    {
        byte[] lengthBytes = new byte[4];
        await ReadExactAsync(stream, lengthBytes, 0, 4);
        int length = BitConverter.ToInt32(lengthBytes, 0);

        byte[] payload = new byte[length];
        await ReadExactAsync(stream, payload, 0, length);

        // Split IV and ciphertext
        byte[] iv = payload[..16];
        byte[] cipher = payload[16..];

        using var aes = CreateAes(passphrase, iv);
        var decryptor = aes.CreateDecryptor();
        byte[] plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
        return Encoding.UTF8.GetString(plain);
    }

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

    static async Task ReadExactAsync(Stream stream, byte[] buffer, int offset, int count)
    {
        int read = 0;
        while (read < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset + read, count - read));
            if (n == 0) throw new IOException("Disconnected");
            read += n;
        }
    }
}