// mac_wifi.swift - the Wi-Fi signal of a Mac server, live, once a second, in large digits, to find the best spot for it
// (MAC_RUNBOOK.md "Finding a Wi-Fi spot"). mac_wifi.command builds and runs it; Control-C stops it.
import CoreWLAN
import Foundation

setbuf(stdout, nil)
let digits: [Character: [String]] = [
    "0": ["█████", "█   █", "█   █", "█   █", "█████"], "1": ["  █  ", " ██  ", "  █  ", "  █  ", " ███ "],
    "2": ["█████", "    █", "█████", "█    ", "█████"], "3": ["█████", "    █", " ████", "    █", "█████"],
    "4": ["█   █", "█   █", "█████", "    █", "    █"], "5": ["█████", "█    ", "█████", "    █", "█████"],
    "6": ["█████", "█    ", "█████", "█   █", "█████"], "7": ["█████", "    █", "   █ ", "  █  ", "  █  "],
    "8": ["█████", "█   █", "█████", "█   █", "█████"], "9": ["█████", "█   █", "█████", "    █", "█████"],
    "-": ["     ", "     ", "█████", "     ", "     "],
]
var best = -200
var recent: [Int] = []
while true {
    var out = "\u{1B}[2J\u{1B}[H\n"
    if let w = CWWiFiClient.shared().interface(), w.rssiValue() != 0 {
        let r = w.rssiValue()
        recent.append(r)
        if recent.count > 10 { recent.removeFirst() }
        let avg = recent.reduce(0, +) / recent.count
        if recent.count == 10 { best = max(best, avg) }
        let (color, word) = r >= -55 ? ("32", "ОТЛИЧНО / EXCELLENT") : r >= -65 ? ("32", "ХОРОШО / GOOD")
            : r >= -72 ? ("33", "СРЕДНЕ / FAIR") : ("31", "ПЛОХО / WEAK")
        for row in 0..<5 {
            out += "      \u{1B}[1;\(color)m" + String(r).map { digits[$0]![row] }.joined(separator: "   ") + "\u{1B}[0m\n"
        }
        let bar = max(0, min(50, (r + 90) * 50 / 50))
        out += "\n      \u{1B}[1;\(color)m" + String(repeating: "█", count: bar) + "\u{1B}[0m" + String(repeating: "░", count: 50 - bar)
        out += "\n\n      \u{1B}[1;\(color)m\(word)\u{1B}[0m\n\n"
        out += "      Среднее за 10 с / 10 s average:  \(avg) dBm\n"
        out += "      Лучшее место / best so far:      " + (best > -200 ? "\(best) dBm" : "...") + "\n"
        out += "      Шум / noise: \(w.noiseMeasurement()) dBm    Скорость / link: \(Int(w.transmitRate())) Mbit/s    Канал / channel: \(w.wlanChannel()?.channelNumber ?? 0)\n\n"
        out += "      Чем ближе к 0, тем лучше: -50 лучше, чем -70.  (Closer to 0 is better.)\n"
    } else {
        out += "      Нет Wi-Fi / no Wi-Fi\n"
    }
    print(out, terminator: "")
    sleep(1)
}
