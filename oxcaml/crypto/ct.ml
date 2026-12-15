let equal a b =
  let la = String.length a in
  if la <> String.length b then false
  else begin
    let acc = ref 0 in
    for i = 0 to la - 1 do
      acc := !acc lor (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i))
    done;
    !acc = 0
  end
