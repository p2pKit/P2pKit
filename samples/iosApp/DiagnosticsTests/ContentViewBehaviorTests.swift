import XCTest
@testable import P2pKitSample

final class ContentViewBehaviorTests: XCTestCase {
    func testSecurityPostureWarningMentionsDevelopmentModeAndPinnedOnly() {
        let warning = ContentView.securityPostureWarning
        XCTAssertTrue(warning.contains("DEVELOPMENT MODE"))
        XCTAssertTrue(warning.contains("accepting any authenticated peer"))
        XCTAssertTrue(warning.contains("PinnedOnly"))
    }

    func testTransferCaptionShowsInboxPathOnlyWhenReceiveCompleted() {
        let completedReceive = ContentView.formatTransferCaption(
            stateLabel: "Completed",
            bytes: 65_536,
            totalBytes: 65_536,
            direction: .receive,
            detail: "uita-accept.bin"
        )
        XCTAssertEqual(
            completedReceive,
            "Completed — 64 KB / 64 KB — Documents/P2pKitInbox/uita-accept.bin"
        )

        for nonCompleted in ["Offered", "Accepted", "Sending (50%)", "Cancelled", "Rejected", "Failed: io"] {
            let caption = ContentView.formatTransferCaption(
                stateLabel: nonCompleted,
                bytes: 16_384,
                totalBytes: 65_536,
                direction: .receive,
                detail: "uita-cancel.bin"
            )
            XCTAssertFalse(
                caption.contains("Documents/P2pKitInbox"),
                "non-completed receive (\(nonCompleted)) must not show inbox path: \(caption)"
            )
        }

        let completedSend = ContentView.formatTransferCaption(
            stateLabel: "Completed",
            bytes: 65_536,
            totalBytes: 65_536,
            direction: .send,
            detail: "uita-accept.bin"
        )
        XCTAssertFalse(completedSend.contains("Documents/P2pKitInbox"))
    }

    func testReconcilePeerDisplayNameReplacesSyntheticManualNameOnly() {
        let resolved = [
            "peer-1": "UitaLivePeer",
            "peer-2": "manual:127.0.0.1:4444",
            "peer-3": ""
        ]
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:12345",
                peerId: "peer-1",
                resolvedNames: resolved
            ),
            "UitaLivePeer"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "BonjourPeer",
                peerId: "peer-1",
                resolvedNames: resolved
            ),
            "BonjourPeer"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:4444",
                peerId: "peer-2",
                resolvedNames: resolved
            ),
            "manual:127.0.0.1:4444"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:5555",
                peerId: "peer-3",
                resolvedNames: resolved
            ),
            "manual:127.0.0.1:5555"
        )
    }

    @MainActor
    func testRunLifecycleCollectionRolesCoverLivePeersSessionsAndSessionState() {
        XCTAssertEqual(SampleRunLifecycle.Run.CollectionRole.peers.label, "peers")
        XCTAssertEqual(SampleRunLifecycle.Run.CollectionRole.sessions.label, "sessions")
        XCTAssertEqual(
            SampleRunLifecycle.Run.CollectionRole.sessionState(sessionId: "s-1").label,
            "session state"
        )
    }
}
