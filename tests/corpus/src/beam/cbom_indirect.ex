defmodule CbomIndirect do
  def through_apply(data), do: apply(:crypto, :hash, [:sha384, data])

  def through_capture(data) do
    digest = &:crypto.hash/2
    digest.(:sha512, data)
  end
end
