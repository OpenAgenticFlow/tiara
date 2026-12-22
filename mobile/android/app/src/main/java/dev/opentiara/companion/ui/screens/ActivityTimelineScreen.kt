package dev.opentiara.companion.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.ActivityFilter
import dev.opentiara.companion.CompanionUiMapper
import dev.opentiara.companion.CompanionUiState
import dev.opentiara.companion.HandoffTicketItem
import dev.opentiara.companion.R
import dev.opentiara.companion.ui.components.ReceiptRowItem
import dev.opentiara.companion.ui.theme.TiaraColors

@Composable
fun ActivityTimelineScreen(
    uiState: CompanionUiState,
    topContentPadding: Dp,
    onSelectFilter: (ActivityFilter) -> Unit,
    onSelectReceipt: (HandoffTicketItem) -> Unit,
    modifier: Modifier = Modifier,
) {
    val filtered = CompanionUiMapper.filterReceipts(uiState.completedReceipts, uiState.activityFilter)
    val groups = CompanionUiMapper.groupReceiptsByDay(filtered)

    LazyColumn(
        contentPadding = PaddingValues(
            start = 20.dp,
            end = 20.dp,
            top = topContentPadding,
            bottom = 28.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier.fillMaxSize(),
    ) {
        item(key = "activity-title") {
            Text(
                text = stringResource(R.string.activity_title),
                style = MaterialTheme.typography.displaySmall,
                modifier = Modifier.padding(top = 2.dp, bottom = 6.dp),
            )
        }

        item(key = "filter-row") {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(bottom = 10.dp),
            ) {
                FilterChipPill(
                    label = stringResource(R.string.filter_all),
                    selected = uiState.activityFilter == ActivityFilter.ALL,
                    onClick = { onSelectFilter(ActivityFilter.ALL) },
                )
                FilterChipPill(
                    label = stringResource(R.string.filter_approvals),
                    selected = uiState.activityFilter == ActivityFilter.APPROVALS,
                    onClick = { onSelectFilter(ActivityFilter.APPROVALS) },
                )
                FilterChipPill(
                    label = stringResource(R.string.filter_otp),
                    selected = uiState.activityFilter == ActivityFilter.OTP,
                    onClick = { onSelectFilter(ActivityFilter.OTP) },
                )
                FilterChipPill(
                    label = stringResource(R.string.filter_takeover),
                    selected = uiState.activityFilter == ActivityFilter.TAKEOVER,
                    onClick = { onSelectFilter(ActivityFilter.TAKEOVER) },
                )
            }
        }

        if (groups.isEmpty()) {
            item(key = "empty-activity") {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 76.dp, horizontal = 20.dp),
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = stringResource(R.string.activity_empty_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = TiaraColors.InkObsidian,
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.activity_empty_body),
                            style = MaterialTheme.typography.bodyMedium,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
        } else {
            for (group in groups) {
                item(key = "header-${group.label}") {
                    Text(
                        text = group.label,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = TiaraColors.InkObsidian,
                        modifier = Modifier.padding(top = 10.dp, bottom = 2.dp),
                    )
                }
                items(group.items, key = { "act-${it.id}" }) { ticket ->
                    ReceiptRowItem(
                        ticket = ticket,
                        onClick = { onSelectReceipt(ticket) },
                    )
                }
            }
        }
    }
}

@Composable
private fun FilterChipPill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = CircleShape,
        color = if (selected) TiaraColors.InkObsidian else TiaraColors.SurfacePaper,
        border = if (selected) null else BorderStroke(1.dp, TiaraColors.HairlineSubtle),
    ) {
        Text(
            text = label,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) TiaraColors.CanvasWhite else TiaraColors.InkSecondary,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
        )
    }
}
