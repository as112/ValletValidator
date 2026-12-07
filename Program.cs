using System.Security.Cryptography;

long attempts = 0;
long reportedMillions = 0;
int matchFound = 0;
int workerCount = Environment.ProcessorCount;

Console.WriteLine($"Starting {workerCount} workers");

Parallel.For(0, workerCount, _ =>
{
	using var rng = RandomNumberGenerator.Create();
	long localAttempts = 0;

	while (Volatile.Read(ref matchFound) == 0)
	{
		var key = GeneratePrivateKey(rng);
		localAttempts++;

		if (BitcoinWalletValidator.IsMatchingWallet(key)
			&& Interlocked.CompareExchange(ref matchFound, 1, 0) == 0)
		{
			var keyHex = Convert.ToHexString(key);
			var fileName = $"key_{Guid.NewGuid()}.txt";
			File.WriteAllText(fileName, keyHex);
			Console.WriteLine($"Match found! Key saved to {fileName}");
			Console.WriteLine(keyHex);
		}

		if (localAttempts >= 10_000)
		{
			var totalAttempts = Interlocked.Add(ref attempts, localAttempts);
			localAttempts = 0;

			long millions = totalAttempts / 1_000_000;
			long previouslyReported = Interlocked.Exchange(ref reportedMillions, millions);
			if (millions > previouslyReported)
				Console.WriteLine($"{DateTimeOffset.Now}: {totalAttempts:N0} keys checked");
		}
	}

	Interlocked.Add(ref attempts, localAttempts);
});

static byte[] GeneratePrivateKey(RandomNumberGenerator rng)
{
	var privateKeyBytes = new byte[32];
	// Puzzle #71 range: 0x400000000000000000 through 0x7fffffffffffffffff.
	// Every value in this range is a valid, nonzero secp256k1 private key.
	rng.GetBytes(privateKeyBytes.AsSpan(23, 9));
	privateKeyBytes[23] = (byte)((privateKeyBytes[23] & 0x3F) | 0x40);
	return privateKeyBytes;
}
