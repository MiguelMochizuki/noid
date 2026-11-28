#!/usr/bin/env python3
"""ASCII network with curved, accelerating flow. Python standard library only.

Run: python3 examples/ascii_mesh.py
Still frame: python3 examples/ascii_mesh.py --frame 3.6 --width 100 --height 36
Colors: --color always|never|auto. Ctrl+C restores the terminal.
"""
import argparse
import bisect
import math
import os
import shutil
import sys
import time

TAU = math.tau
PERIOD = 12.0
RAMP = " .:-=+*#%@"


def flow_distance(seconds):
    """Integral of a positive, smoothly varying speed; two laps per cycle."""
    phase = seconds / PERIOD * TAU
    return 2 * (seconds / PERIOD - 0.42 / TAU * math.sin(phase))


def mix(a, b, t):
    return tuple(x + (y - x) * t for x, y in zip(a, b))


class Mesh:
    def __init__(self, width, height):
        self.width, self.height = width, height
        self.scale = min(width / 8.5, height * 2 / 6.7) * 10
        self.centers = []
        for i in range(8):
            angle = i / 8 * TAU
            z = math.sin(angle) * 0.5
            self.centers.append((math.cos(angle) * width * 0.37 * (10 - z) / self.scale,
                                 math.sin(angle) * height * 0.62 * (10 - z) / self.scale, z))
        self.samples = []
        for u in range(64):
            a = u / 64 * TAU
            ca, sa = math.cos(a), math.sin(a)
            for v in range(18):
                b = v / 18 * TAU
                cb, sb = math.cos(b), math.sin(b)
                self.samples.append(((0.65 + 0.14 * cb) * ca,
                                     (0.65 + 0.14 * cb) * sa, 0.14 * sb,
                                     cb * ca, cb * sa, sb))
        # Cache the static lattice and equal-distance curve samples once per resize.
        self.lattice = []
        inner = [self.shell(p, 0.84) for p in self.centers]
        outer = [self.shell(p, 1.16) for p in self.centers]
        for i in range(8):
            j = (i + 1) % 8
            for a, b in [(inner[i], inner[j]), (outer[i], outer[j]),
                         (inner[i], outer[i]), (inner[i], outer[j]),
                         (self.centers[i], self.centers[j])]:
                x, y, _ = self.project(a)
                xx, yy, _ = self.project(b)
                steps = max(1, math.ceil(math.hypot(xx - x, (yy - y) * 2)))
                self.lattice.extend(mix(a, b, k / steps) for k in range(steps + 1))
        raw, lengths = [], [0.0]
        for k in range(513):
            u = k / 512 * 8
            i, t = int(u) % 8, u - int(u)
            a, b, c, d = (self.centers[j % 8] for j in [i - 1, i, i + 1, i + 2])
            p = tuple(0.5 * (2 * b[q] + (-a[q] + c[q]) * t
                      + (2*a[q] - 5*b[q] + 4*c[q] - d[q]) * t*t
                      + (-a[q] + 3*b[q] - 3*c[q] + d[q]) * t*t*t) for q in range(3))
            if raw:
                x, y, _ = self.project(p)
                xx, yy, _ = self.project(raw[-1])
                lengths.append(lengths[-1] + math.hypot(x - xx, (y - yy) * 2))
            raw.append(p)
        self.route = []
        for k in range(512):
            distance = k / 512 * lengths[-1]
            end = max(1, min(512, bisect.bisect_left(lengths, distance)))
            t = (distance - lengths[end - 1]) / (lengths[end] - lengths[end - 1])
            self.route.append(mix(raw[end - 1], raw[end], t))

    def shell(self, point, factor):
        x, y, z = point
        # Put the lattice behind the rings without changing its screen alignment.
        ratio = (11 - z) / (10 - z)
        return x * factor * ratio, y * factor * ratio, z - 1

    def project(self, point):
        x, y, z = point
        depth = 10 - z
        return (self.width / 2 + x * self.scale / depth,
                self.height * 0.52 - y * self.scale / depth * 0.5, depth)

    def position(self, distance):
        u = distance % 1 * len(self.route)
        i = int(u)
        return mix(self.route[i], self.route[(i + 1) % len(self.route)], u - i)

    def render(self, seconds, color=False):
        seconds %= PERIOD
        phase = seconds / PERIOD * TAU
        count = self.width * self.height
        depth, light, green = [math.inf] * count, [0.0] * count, [0.0] * count
        chars = [" "] * count

        def plot(point, value, accent=0.0, char=None):
            x, y, z = self.project(point)
            col, row = math.floor(x), math.floor(y)
            if not (0 <= col < self.width and 0 <= row < self.height):
                return
            index = row * self.width + col
            if z >= depth[index]:
                return
            depth[index], light[index], green[index] = z, min(1.0, value), min(1.0, accent)
            chars[index] = char or RAMP[max(1, min(len(RAMP) - 1, round(value * (len(RAMP) - 1))))]

        waves = []
        for i, origin in enumerate(self.centers):
            age = (seconds - i * 1.5) % PERIOD
            if age < 2.1:
                fade_in = min(1.0, age / 0.14)
                fade_out = max(0.0, min(1.0, (2.1 - age) / 0.5))
                fade = fade_in * fade_in * (3 - 2 * fade_in) * fade_out * fade_out * (3 - 2 * fade_out)
                waves.append((origin, 0.35 + age * 1.7, math.exp(-age * 0.65) * fade * 0.65))
        heads = [self.position(flow_distance(seconds) + i / 4) for i in range(4)]
        waves.extend((p, 0.2, 0.4) for p in heads)

        def response(point):
            energy, dx, dy = 0.0, 0.0, 0.0
            for origin, radius, strength in waves:
                x, y = point[0] - origin[0], point[1] - origin[1]
                distance = math.hypot(x, y)
                front = (distance - radius) / 0.65
                local = math.exp(-front * front) * strength
                energy += local
                push = math.sin(front * 2) * local * 0.07 / (distance or 1)
                dx, dy = dx + x * push, dy + y * push
            return min(1.0, energy), dx, dy

        for p in self.lattice:
            energy, dx, dy = response(p)
            plot((p[0] + dx, p[1] + dy, p[2]), 0.06 + energy * 0.65,
                 energy, "+" if energy > 0.55 else ":" if energy > 0.2 else ".")
        # Lag is measured in seconds: accelerated packets produce naturally longer trails.
        for packet in range(4):
            for tail in range(27, -1, -1):
                age = tail * 0.011
                x, y, z = self.position(flow_distance(seconds - age) + packet / 4)
                plot((x, y, z + 0.24), 0.12 + math.exp(-age * 9) * 0.8,
                     0.85, "*" if tail == 0 else "+" if tail < 5 else ":")
        for i, center in enumerate(self.centers):
            pitch, yaw = 0.25 + math.sin(phase + i) * 0.06, math.sin(phase + i * 0.7) * 0.25
            cp, sp, cy, sy = math.cos(pitch), math.sin(pitch), math.cos(yaw), math.sin(yaw)
            energy, _, _ = response(center)
            for x, y, z, nx, ny, nz in self.samples:
                xx, zz = x * cy + z * sy, z * cy - x * sy
                yy, zz = y * cp - zz * sp, y * sp + zz * cp
                nxx, nzz = nx * cy + nz * sy, nz * cy - nx * sy
                nyy, nzz = ny * cp - nzz * sp, ny * sp + nzz * cp
                if nzz < -0.2:
                    continue
                diffuse = max(0.0, -nxx * 0.35 + nyy * 0.55 + nzz * 0.76)
                plot((center[0] + xx, center[1] + yy, center[2] + zz),
                     0.22 + diffuse * 0.65, energy * 0.75)
        if not color:
            return "\n".join("".join(chars[y*self.width:(y+1)*self.width]) for y in range(self.height))
        output, previous = [], None
        for y in range(self.height):
            for x in range(self.width):
                i = y * self.width + x
                if chars[i] != " ":
                    level, accent = round(light[i] * 5) / 5, round(green[i] * 4) / 4
                    ink = round(35 + level * 220)
                    rgb = (round(ink * (1 - accent)), round(ink * (1 - accent) + level * 255 * accent),
                           round(ink * (1 - accent) + level * 65 * accent))
                    if rgb != previous:
                        output.append(f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m")
                        previous = rgb
                output.append(chars[i])
            if y + 1 < self.height:
                output.append("\n")
        return "".join(output) + "\x1b[0m"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frame", type=float, help="Render one deterministic frame at this time in seconds")
    parser.add_argument("--width", type=int)
    parser.add_argument("--height", type=int)
    parser.add_argument("--fps", type=int, default=30)
    parser.add_argument("--duration", type=float, default=0, help="Stop after N seconds; zero runs until Ctrl+C")
    parser.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    args = parser.parse_args()
    colored = args.color == "always" or (args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ)

    def dimensions():
        size = shutil.get_terminal_size((100, 37))
        return (max(40, min(200, args.width or size.columns)),
                max(14, min(70, args.height or size.lines - 1)))

    shape = dimensions()
    mesh = Mesh(*shape)
    if args.frame is not None or not sys.stdout.isatty():
        print(mesh.render(args.frame if args.frame is not None else 0, colored))
        return
    interval = 1 / max(10, min(60, args.fps))
    start = time.monotonic()
    try:
        sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J")
        while True:
            tick = time.monotonic()
            if args.duration > 0 and tick - start >= args.duration:
                break
            new_shape = dimensions()
            if new_shape != shape:
                shape, mesh = new_shape, Mesh(*new_shape)
                sys.stdout.write("\x1b[2J")
            sys.stdout.write("\x1b[H" + mesh.render(tick - start, colored))
            sys.stdout.flush()
            time.sleep(max(0, interval - (time.monotonic() - tick)))
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\x1b[0m\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
