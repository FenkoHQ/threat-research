"""Inventory a .NET assembly: identity, resources, and types grouped by namespace. Read-only."""
import argparse
from collections import defaultdict
from hashlib import sha256

import dnfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assembly")
    args = parser.parse_args()
    pe = dnfile.dnPE(args.assembly)
    if pe.net is None:
        parser.error("Input is not a managed .NET assembly")
    md = pe.net.mdtables
    asm = md.Assembly.rows[0] if md.Assembly and md.Assembly.num_rows else None
    if asm:
        print(f"Assembly: {asm.Name} {asm.MajorVersion}.{asm.MinorVersion}.{asm.BuildNumber}.{asm.RevisionNumber}")
    for ref in md.AssemblyRef or ():
        print(f"  ref {ref.Name} {ref.MajorVersion}.{ref.MinorVersion}")
    print("\nResources:")
    for resource in pe.net.resources or ():
        if isinstance(resource.data, (bytes, bytearray)):
            print(f"  {resource.name!s:60} {len(resource.data):>10} sha256={sha256(resource.data).hexdigest()}")
        else:
            print(f"  {resource.name!s:60} external")
    print("\nTypes by namespace:")
    namespaces = defaultdict(list)
    for row in md.TypeDef.rows:
        namespaces[str(row.TypeNamespace)].append(str(row.TypeName))
    for namespace, names in sorted(namespaces.items(), key=lambda item: (-len(item[1]), item[0])):
        print(f"  {namespace or '<global>':50} {len(names):5}  e.g. {', '.join(names[:6])}")
    heap_size = len(pe.net.user_strings.__data__) if pe.net.user_strings else 0
    print("\nMethodDef rows:", md.MethodDef.num_rows if md.MethodDef else 0, " UserString heap:", heap_size)


if __name__ == "__main__":
    main()
