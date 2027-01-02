# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild the transparent README mark in Blender, without external assets."""
from math import copysign, cos, pi, sin
from pathlib import Path
import sys

import bpy
from mathutils import Vector

ROOT = Path(__file__).resolve().parents[2]
bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
scene.render.engine = "CYCLES"
scene.cycles.samples = 40
scene.cycles.seed = 17
scene.cycles.use_denoising = True
scene.render.film_transparent = True
# Keep Blender's local scene filename out of the public PNG.
for prop in scene.render.bl_rna.properties:
    if prop.identifier.startswith("use_stamp_") and prop.type == "BOOLEAN":
        setattr(scene.render, prop.identifier, False)
scene.render.resolution_x = scene.render.resolution_y = 512
scene.render.resolution_percentage = 100
scene.render.image_settings.file_format = "PNG"
scene.render.image_settings.color_mode = "RGBA"
scene.view_settings.view_transform = "Standard"
scene.world = bpy.data.worlds.new("Studio")
scene.world.color = (0.32, 0.39, 0.5)


def enamel(name, base, metal):
    mat = bpy.data.materials.new(name)
    mat.diffuse_color = (*base, 1)
    mat.use_nodes = True
    shader = mat.node_tree.nodes.get("Principled BSDF")
    shader.inputs["Base Color"].default_value = mat.diffuse_color
    shader.inputs["Metallic"].default_value = metal
    shader.inputs["Roughness"].default_value = 0.31
    return mat


face = enamel("Cobalt", (0.022, 0.25, 0.78), 0.56)
edge = enamel("Ink", (0.018, 0.08, 0.24), 0.46)
accent = enamel("Glacier", (0.025, 0.81, 0.73), 0.48)


def relief(name, points, front, material):
    n = len(points)
    verts = [(x, y, z) for z in (-0.44, front) for x, y in points]
    # Bridge the two arcs with quads so the concave caps remain planar.
    strips = [(i, i + 1, n - i - 2, n - i - 1) for i in range(n // 2 - 1)]
    faces = [tuple(reversed(f)) for f in strips]
    faces.extend(tuple(v + n for v in f) for f in strips)
    for i in range(n):
        j = (i + 1) % n
        faces.append((i, j, j + n, i + n))
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(verts, [], faces)
    mesh.update()
    assert not mesh.validate()
    obj = bpy.data.objects.new(name, mesh)
    scene.collection.objects.link(obj)
    mesh.materials.append(material)
    mesh.materials.append(edge)
    for polygon in list(mesh.polygons)[-n:]:
        polygon.material_index = 1
        polygon.use_smooth = True
    bevel = obj.modifiers.new("Polished rim", "BEVEL")
    bevel.width = 0.045
    bevel.segments = 6
    bevel.limit_method = "ANGLE"
    bevel.angle_limit = 0.44
    bevel.use_clamp_overlap = False
    bevel.harden_normals = True
    obj.modifiers.new("Planar highlights", "WEIGHTED_NORMAL").keep_sharp = True


def arc(a, b):
    # Clip two concentric superellipses along the same diagonal.
    def power(t):
        return copysign(abs(t) ** 0.73, t)

    def xy(t):
        return a * power(cos(t)), b * power(sin(t))

    def cut(lo, hi, left):
        for _ in range(50):
            mid = (lo + hi) / 2
            x, y = xy(mid)
            if (x - 0.66 * y < -0.565) == left:
                hi = mid
            else:
                lo = mid
        return hi

    start, end = cut(0, pi / 2, True), cut(pi, 1.5 * pi, False)
    return [xy(start + i * (end - start) / 64) for i in range(65)]


ring = arc(2.0, 2.45) + arc(1.04, 1.53)[::-1]
relief("Zero upper", ring, 0.46, face)
relief("Zero lower", [(-x, -y) for x, y in ring], 0.46, face)
relief("Slash", [(-1.83, -2.29), (-1.20, -2.29), (1.83, 2.29), (1.20, 2.29)],
       0.55, accent)

bpy.ops.object.camera_add(location=(-2.8, 3.9, 20))
camera = scene.camera = bpy.context.object
camera.rotation_euler = (-0.154, -0.126, -0.046)
camera.location = camera.rotation_euler.to_matrix() @ Vector((0, 0, 20))
camera.data.type = "ORTHO"
camera.data.ortho_scale = 5.65
for name, pos, size, power, color in [
    ("Softbox", (-3, 5, 5), 5, 780, (0.8, 0.96, 1)),
    ("Fill", (4, -4, 4), 4, 310, (0.54, 0.76, 1)),
    ("Rim", (4, 4, -1), 3, 830, (0.46, 0.99, 1)),
    ("Bounce", (-4, -4, -2), 3, 490, (0.22, 0.45, 1)),
]:
    bpy.ops.object.light_add(type="AREA", location=pos)
    lamp = bpy.context.object
    lamp.name = name
    lamp.data.energy = power
    lamp.data.color = color
    lamp.data.size = size
    lamp.rotation_euler = (-Vector(pos)).to_track_quat("-Z", "Y").to_euler()

output = ROOT / "assets/brand/zero.png"
output.parent.mkdir(parents=True, exist_ok=True)
if "--" in sys.argv:
    bpy.ops.wm.save_as_mainfile(filepath=str(Path(sys.argv[sys.argv.index("--") + 1]).resolve()))
scene.render.filepath = str(output)
bpy.ops.render.render(write_still=True)
