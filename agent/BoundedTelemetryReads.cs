namespace SentinelAI.Agent;

/// <summary>One dedicated reader per source. A source that outlives a deadline keeps its slot until it returns.</summary>
internal sealed class BoundedTelemetryReads(int slots)
{
    private readonly Task?[] _pending = new Task?[slots];
    private readonly object _gate = new();

    public int PendingCount
    {
        get
        {
            lock (_gate)
            {
                return _pending.Count(task => task is { IsCompleted: false });
            }
        }
    }

    public Task<T?> Start<T>(int slot, Func<T?> read, Func<string, T?> failed) where T : class
    {
        lock (_gate)
        {
            if (_pending[slot] is { IsCompleted: false })
            {
                return Task.FromResult<T?>(null);
            }

            var task = Task.Factory.StartNew<T?>(() =>
            {
                try
                {
                    return read();
                }
                catch (Exception exception)
                {
                    return failed(EndpointTelemetryNormalizer.Classify(exception));
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            _pending[slot] = task;
            return task;
        }
    }

    public static async Task WaitAsync(Task[] all, TimeSpan budget, TimeProvider time,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var deadline = Task.Delay(budget, time, timeout.Token);
        await Task.WhenAny(Task.WhenAll(all), deadline).ConfigureAwait(false);
        await timeout.CancelAsync().ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
    }

    public static T Result<T>(Task<T?> task, T unavailable, Func<T, bool> isValid) where T : class =>
        task.IsCompletedSuccessfully && task.Result is { } section && isValid(section) ? section : unavailable;
}
