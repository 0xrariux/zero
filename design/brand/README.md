# Zero artwork

The [README mark](../../assets/brand/zero.png) is a transparent 512 × 512
Cycles render of two beveled cobalt arcs and a turquoise slash. The design
uses procedural meshes, with no external fonts or textures. The repository
[license](../../COPYING) covers the original artwork and script.

Building Zero does not require Blender. To regenerate the artwork, use
Blender 5.3.0 from the repository root. The command replaces
`assets/brand/zero.png`. Run it in a clean copy if you want to compare
the output with the checked-in image.

```sh
blender -b --factory-startup --python-exit-code 1 --python design/brand/build_logo.py
```

To save the editable scene as well, create the `target` directory first
and append `-- target/zero.blend` to the command. If the shell cannot find
`blender`, use the path to the executable inside your Blender installation.
