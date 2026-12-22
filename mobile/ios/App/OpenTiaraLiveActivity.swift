#if canImport(ActivityKit) && canImport(WidgetKit) && canImport(SwiftUI)
import ActivityKit
import OpenTiaraCore
import SwiftUI
import WidgetKit

@available(iOS 16.2, *)
public struct HandoffActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var status: String
        public var summary: String
        public var expiresAt: Date

        public init(status: String, summary: String, expiresAt: Date) {
            self.status = status
            self.summary = summary
            self.expiresAt = expiresAt
        }
    }

    public let ticketId: String
    public let origin: String
    public let action: String
    public let riskLevel: String

    public init(ticketId: String, origin: String, action: String, riskLevel: String) {
        self.ticketId = ticketId
        self.origin = origin
        self.action = action
        self.riskLevel = riskLevel
    }
}

@available(iOS 16.2, *)
public struct OpenTiaraLiveActivityWidget: Widget {
    public init() {}

    public var body: some WidgetConfiguration {
        ActivityConfiguration(for: HandoffActivityAttributes.self) { context in
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(context.state.status)
                        .font(.caption.monospaced().bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.orange.opacity(0.18))
                        .cornerRadius(6)
                    Spacer()
                    Text("0 B to LLM")
                        .font(.caption2.monospaced().bold())
                        .foregroundColor(.green)
                }
                Text(context.state.summary)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(2)
                HStack {
                    Text(context.attributes.origin)
                        .font(.caption2.monospaced())
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                    Spacer()
                    Text(timerInterval: Date()...context.state.expiresAt, countsDown: true)
                        .font(.caption.monospacedDigit().bold())
                }
            }
            .padding(14)
            .widgetURL(URL(string: "opentiara://ticket/\(context.attributes.ticketId)"))
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Text(context.state.status)
                        .font(.caption2.monospaced().bold())
                        .foregroundColor(.orange)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(timerInterval: Date()...context.state.expiresAt, countsDown: true)
                        .font(.caption.monospacedDigit().bold())
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(context.state.summary)
                            .font(.caption.weight(.semibold))
                            .lineLimit(2)
                        Text("\(context.attributes.origin) · 0 B to LLM")
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                    }
                }
            } compactLeading: {
                Image(systemName: "hand.raised.fill")
                    .foregroundColor(.orange)
            } compactTrailing: {
                Text(timerInterval: Date()...context.state.expiresAt, countsDown: true)
                    .font(.caption2.monospacedDigit().bold())
            } minimal: {
                Image(systemName: "shield.lefthalf.filled")
                    .foregroundColor(.orange)
            }
        }
    }
}
#endif
