using NBitcoin;

public static class BitcoinWalletValidator
{
	private const string ExpectedAddress = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU";

	/// <summary>
	/// Проверяет, соответствует ли приватный ключ заданному Bitcoin P2PKH адресу.
	/// </summary>
	public static bool IsMatchingWallet(byte[] privateKeyBytes)
	{
		if (privateKeyBytes.Length != 32)
			return false;

		try
		{
			var privateKey = new Key(privateKeyBytes);
			var address = privateKey.PubKey
				.GetAddress(ScriptPubKeyType.Legacy, Network.Main)
				.ToString();

			return string.Equals(
				address,
				ExpectedAddress,
				StringComparison.Ordinal);
		}
		catch (ArgumentException)
		{
			return false;
		}
	}
}
