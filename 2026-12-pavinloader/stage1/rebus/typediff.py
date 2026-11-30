"""List types/resources present in a suspect .NET assembly but absent from one or more clean references. Read-only."""
import argparse
import dnfile


def types(path):
    pe = dnfile.dnPE(path)
    md = pe.net.mdtables
    out = {}
    for t in md.TypeDef.rows:
        meths = 0
        try:
            meths = len(t.MethodList)
        except Exception:
            pass
        out[f"{t.TypeNamespace}.{t.TypeName}".lstrip(".")] = meths
    res = {str(r.name): len(r.data) if isinstance(r.data, (bytes, bytearray)) else 0 for r in (pe.net.resources or [])}
    asm = md.Assembly.rows[0] if md.Assembly and md.Assembly.num_rows else None
    refs = [str(r.Name) for r in (md.AssemblyRef.rows if md.AssemblyRef else [])]
    return out, res, (str(asm.Name), f"{asm.MajorVersion}.{asm.MinorVersion}.{asm.BuildNumber}") if asm else None, refs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suspect")
    parser.add_argument("reference", nargs="+")
    args = parser.parse_args()
    st, sr, sa, srefs = types(args.suspect)
    ct, cr, crefs = {}, {}, set()
    for c in args.reference:
        t, r, a, refs = types(c)
        ct.update(t); cr.update(r); crefs.update(refs)
        print(f"clean: {a} {len(t)} types  {c}")
    print(f"suspect: {sa} {len(st)} types")
    print("\nextra assembly refs:", sorted(set(srefs) - crefs))
    extra = sorted(k for k in st if k not in ct)
    print(f"\ntypes only in suspect ({len(extra)}):")
    for k in extra:
        print(f"  {k}  methods={st[k]}")
    print("\nresources only in suspect:")
    for k, v in sr.items():
        if k not in cr:
            print(f"  {k}  {v} bytes")


if __name__ == "__main__":
    main()
